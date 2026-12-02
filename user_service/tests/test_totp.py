"""Unit tests for the MFA primitives in user_service/mfa.py.

The HOTP and TOTP functions are checked against the official test vectors
published in RFC 4226 (Appendix D) and RFC 6238 (Appendix B).
"""
import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import pytest

from common.errors import ValidationError
from user_service import mfa

pytestmark = pytest.mark.mfa

RFC_SECRET = b"12345678901234567890"

# RFC 4226 Appendix D: HOTP values for counters 0..9.
RFC4226 = ["755224", "287082", "359152", "969429", "338314",
           "254676", "287922", "162583", "399871", "520489"]

# RFC 6238 Appendix B (SHA-1, 8 digits).
RFC6238 = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
           (1234567890, "89005924"), (2000000000, "69279037"),
           (20000000000, "65353130")]


@pytest.mark.parametrize("counter, expected", list(enumerate(RFC4226)))
def test_hotp_matches_rfc4226_vectors(counter, expected):
    assert mfa.hotp(RFC_SECRET, counter) == expected


@pytest.mark.parametrize("unix_time, expected", RFC6238)
def test_totp_matches_rfc6238_vectors(unix_time, expected):
    assert mfa.totp(RFC_SECRET, unix_time, digits=8, digest=hashlib.sha1) == expected


def test_time_step_is_floor_of_thirty_seconds():
    assert mfa.time_step(0) == 0
    assert mfa.time_step(29.999) == 0
    assert mfa.time_step(30) == 1
    assert mfa.time_step(59) == 1


@pytest.mark.parametrize("offset_steps, accepted", [
    (0, True), (-1, True), (1, True), (-2, False), (2, False)])
def test_match_totp_accepts_one_step_of_clock_drift(offset_steps, accepted):
    now = 1_800_000_000
    code = mfa.totp(RFC_SECRET, now + offset_steps * mfa.PERIOD_SECONDS)
    step = mfa.match_totp(RFC_SECRET, code, for_time=now)
    assert (step is not None) is accepted
    if accepted:
        assert step == mfa.time_step(now) + offset_steps


def test_match_totp_rejects_replayed_and_older_codes():
    now = 1_800_000_000
    code = mfa.totp(RFC_SECRET, now)
    step = mfa.match_totp(RFC_SECRET, code, for_time=now)
    assert mfa.match_totp(RFC_SECRET, code, last_used_step=step, for_time=now) is None
    older = mfa.totp(RFC_SECRET, now - mfa.PERIOD_SECONDS)
    assert mfa.match_totp(RFC_SECRET, older, last_used_step=step, for_time=now) is None


def test_derived_seed_is_deterministic_and_salted(monkeypatch):
    first = mfa.derive_seed(7, "aa" * 16)
    assert first == mfa.derive_seed(7, "aa" * 16)
    assert len(first) == mfa.SEED_BYTES == 20
    assert first != mfa.derive_seed(7, "bb" * 16)       # new enrollment, new seed
    assert first != mfa.derive_seed(8, "aa" * 16)       # other user, other seed
    monkeypatch.setenv("MFA_SEED_KEY", "a-different-server-key")
    assert first != mfa.derive_seed(7, "aa" * 16)       # database alone is not enough


def test_seed_falls_back_to_secret_key_without_mfa_seed_key(monkeypatch):
    monkeypatch.delenv("MFA_SEED_KEY")
    assert len(mfa.derive_seed(1, "cc" * 16)) == 20


def test_base32_secret_round_trips_and_has_no_padding():
    seed = mfa.derive_seed(1, mfa.new_salt())
    secret = mfa.seed_to_base32(seed)
    assert len(secret) == 32 and "=" not in secret
    assert base64.b32decode(secret) == seed


def test_provisioning_uri_contains_app_parameters():
    uri = mfa.provisioning_uri("JBSWY3DPEHPK3PXP", "admin")
    parsed = urlparse(uri)
    assert parsed.scheme == "otpauth" and parsed.netloc == "totp"
    assert parsed.path == "/Security%20Incident%20System:admin"
    query = parse_qs(parsed.query)
    assert query["secret"] == ["JBSWY3DPEHPK3PXP"]
    assert query["digits"] == ["6"] and query["period"] == ["30"]
    assert query["algorithm"] == ["SHA1"]


def test_recovery_codes_are_unique_and_well_formed():
    codes = mfa.generate_recovery_codes()
    assert len(codes) == 10 and len(set(codes)) == 10
    for code in codes:
        assert len(code) == 11 and code[5] == "-"
        assert set(code.replace("-", "")) <= set(mfa.RECOVERY_ALPHABET)


def test_recovery_code_hash_ignores_case_and_dashes():
    assert mfa.hash_recovery_code("ABCDE-FGHJK") == mfa.hash_recovery_code("abcdefghjk")
    assert mfa.hash_recovery_code("ABCDE-FGHJK") != mfa.hash_recovery_code("ABCDE-FGHJM")


def test_challenge_tokens_are_random_and_stored_hashed():
    first, second = mfa.new_challenge_token(), mfa.new_challenge_token()
    assert first != second and len(first) >= 40
    assert mfa.hash_token(first) == hashlib.sha256(first.encode()).hexdigest()


@pytest.mark.parametrize("value, expected", [("012345", "012345"), ("123 456", "123456")])
def test_validate_code_accepts_six_digits(value, expected):
    assert mfa.validate_code(value) == expected


@pytest.mark.parametrize("value", [123456, None, "12345", "1234567", "12a456", ""])
def test_validate_code_rejects_bad_input(value):
    with pytest.raises(ValidationError):
        mfa.validate_code(value)


@pytest.mark.parametrize("value", [None, 42, "short", "ABCDE-FGHJK-LMNOP"])
def test_validate_recovery_code_rejects_bad_input(value):
    with pytest.raises(ValidationError):
        mfa.validate_recovery_code(value)


@pytest.mark.parametrize("value", [None, 7, "x" * 19, "x" * 101])
def test_validate_challenge_token_rejects_bad_input(value):
    with pytest.raises(ValidationError, match="mfa_token"):
        mfa.validate_challenge_token(value)


def test_totp_code_tool_matches_the_server(capsys):
    from user_service import totp_code
    secret = mfa.seed_to_base32(RFC_SECRET)
    code, seconds_left = totp_code.current_code(secret.lower(), for_time=59)
    assert code == "287082" and seconds_left == 1          # RFC 6238 T=1, 6 digits
    assert totp_code.main([secret]) == 0
    assert "valid for" in capsys.readouterr().out
    assert totp_code.main(["not base32!"]) == 2
