"""Multi-factor authentication building blocks for Service 1.

Implemented by: Adam Yahya

TOTP codes (RFC 6238) as shown by authenticator apps. Standard library only.
The TOTP seed is derived from ``MFA_SEED_KEY`` and a per-enrollment salt, so it
is never stored. Recovery codes and challenge tokens are stored as hashes.
"""
import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import struct
import time
from urllib.parse import quote, urlencode

from common import config
from common.errors import ValidationError

DIGITS = 6
PERIOD_SECONDS = 30
ALLOWED_DRIFT_STEPS = 1
ALGORITHM = "SHA1"            # what every authenticator app supports
ISSUER = "Security Incident System"
SEED_BYTES = 20               # 160 bits, RFC 4226 section 4 (R6)

RECOVERY_CODE_COUNT = 10
RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # no 0/O, 1/I/L
RECOVERY_CODE_LENGTH = 10

CHALLENGE_SECONDS = 300       # the password step is valid for 5 minutes
MAX_CHALLENGE_ATTEMPTS = 5    # wrong codes allowed per challenge
LOCKOUT_THRESHOLD = 10        # consecutive wrong codes before a lockout
LOCKOUT_SECONDS = 15 * 60

CODE_PATTERN = re.compile(r"^[0-9]{6}$")
RECOVERY_PATTERN = re.compile(r"^[A-Z0-9]{10}$")

logger = logging.getLogger(__name__)
_warned_about_key = False


def clock():
    """Current Unix time in seconds. Tests replace this to control time."""
    return time.time()


# --------------------------------------------------------------------------
# HOTP / TOTP (RFC 4226 and RFC 6238)
# --------------------------------------------------------------------------

def hotp(key, counter, digits=DIGITS, digest=hashlib.sha1):
    """HMAC-based one-time password (RFC 4226 section 5). Returns zero-padded text."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F                               # dynamic truncation
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10 ** digits)).zfill(digits)


def time_step(for_time=None):
    """The RFC 6238 time step ``T = floor(unix_time / 30)``."""
    now = clock() if for_time is None else for_time
    return int(now // PERIOD_SECONDS)


def totp(key, for_time=None, digits=DIGITS, digest=hashlib.sha1):
    """Time-based one-time password (RFC 6238 section 4)."""
    return hotp(key, time_step(for_time), digits, digest)


def match_totp(key, code, last_used_step=None, for_time=None):
    """Return the time step a code matches, or ``None``.

    Checks the current step, then one step back and one forward. Steps not newer
    than ``last_used_step`` are rejected (replay protection).
    """
    current = time_step(for_time)
    for step in (current, current - 1, current + 1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(hotp(key, step), code):
            return step
    return None


# --------------------------------------------------------------------------
# Seeds (derived, never stored)
# --------------------------------------------------------------------------

def _seed_key():
    """The server-side key used to derive TOTP seeds and hash recovery codes.

    ``MFA_SEED_KEY`` should be set in every deployment. For local development
    only, a key is derived from ``SECRET_KEY`` and a warning is logged once.
    """
    global _warned_about_key
    key = os.environ.get("MFA_SEED_KEY")
    if key:
        return key.encode("utf-8")
    if not _warned_about_key:
        logger.warning("MFA_SEED_KEY is not set; deriving it from SECRET_KEY "
                       "(acceptable for local development only)")
        _warned_about_key = True
    return hmac.new(config.SECRET_KEY.encode("utf-8"), b"service1-mfa-seed-key",
                    hashlib.sha256).digest()


def new_salt():
    """A random 128-bit salt for one enrollment, as hex text."""
    return secrets.token_hex(16)


def derive_seed(user_id, salt):
    """The 20-byte TOTP seed of one enrollment. The salt is stored, the seed is not."""
    message = f"totp-seed:v1:{user_id}:{salt}".encode("utf-8")
    return hmac.new(_seed_key(), message, hashlib.sha256).digest()[:SEED_BYTES]


def seed_to_base32(seed):
    """Seed in the Base32 form authenticator apps expect (no padding)."""
    return base64.b32encode(seed).decode("ascii").rstrip("=")


def provisioning_uri(secret_base32, account_name):
    """The ``otpauth://`` URI that authenticator apps import (or scan as QR).

    Format: https://github.com/google/google-authenticator/wiki/Key-Uri-Format
    """
    label = quote(f"{ISSUER}:{account_name}", safe=":@")
    query = urlencode({
        "secret": secret_base32,
        "issuer": ISSUER,
        "algorithm": ALGORITHM,
        "digits": DIGITS,
        "period": PERIOD_SECONDS,
    })
    return f"otpauth://totp/{label}?{query}"


# --------------------------------------------------------------------------
# Recovery codes and login challenges
# --------------------------------------------------------------------------

def generate_recovery_codes(count=RECOVERY_CODE_COUNT):
    """Return ``count`` new one-time recovery codes such as ``K7QMX-2RHVA``."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET)
                      for _ in range(RECOVERY_CODE_LENGTH))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def normalize_recovery_code(code):
    """Upper-case a recovery code and drop dashes and spaces."""
    return code.upper().replace("-", "").replace(" ", "")


def hash_recovery_code(code):
    """Keyed hash stored instead of the recovery code itself."""
    message = b"recovery:" + normalize_recovery_code(code).encode("utf-8")
    return hmac.new(_seed_key(), message, hashlib.sha256).hexdigest()


def new_challenge_token():
    """Random token that identifies one pending MFA login (256 bits)."""
    return secrets.token_urlsafe(32)


def hash_token(token):
    """SHA-256 of a challenge token; only the hash is stored."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------

def validate_code(value):
    """Check a submitted 6-digit code. Numbers are refused: JSON loses leading zeros.

    :raises ValidationError: if it is not exactly 6 digits of text.
    """
    if not isinstance(value, str):
        raise ValidationError("code must be text with 6 digits, for example \"012345\"")
    value = value.replace(" ", "")
    if not CODE_PATTERN.match(value):
        raise ValidationError("code must be exactly 6 digits")
    return value


def validate_recovery_code(value):
    """Check the format of a submitted recovery code (``XXXXX-XXXXX``)."""
    if not isinstance(value, str):
        raise ValidationError("recovery_code must be text")
    if not RECOVERY_PATTERN.match(normalize_recovery_code(value)):
        raise ValidationError("recovery_code must look like XXXXX-XXXXX")
    return value


def validate_challenge_token(value):
    """Check the format of a submitted ``mfa_token``."""
    if not isinstance(value, str) or not 20 <= len(value) <= 100:
        raise ValidationError("mfa_token is not valid")
    return value
