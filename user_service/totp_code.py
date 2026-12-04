"""Print the current TOTP code for an MFA secret, like an authenticator app.

Implemented by: Adam Yahya

For demonstrations and testing without a phone::

    python -m user_service.totp_code JHPJ7745OQZ6T6MCPWEIHODNQJI2ZH3O
"""
import argparse
import base64
import binascii
import sys

from user_service import mfa


def current_code(secret, for_time=None):
    """Return (code, seconds_left) for a Base32 secret."""
    cleaned = secret.replace(" ", "").upper()
    try:
        seed = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError):
        raise ValueError("secret is not valid Base32") from None
    now = mfa.clock() if for_time is None else for_time
    seconds_left = mfa.PERIOD_SECONDS - int(now) % mfa.PERIOD_SECONDS
    return mfa.totp(seed, now), seconds_left


def main(argv=None):
    parser = argparse.ArgumentParser(description="Print the current 6-digit TOTP code.")
    parser.add_argument("secret", help="the Base32 secret returned by /users/mfa/setup")
    args = parser.parse_args(argv)
    try:
        code, seconds_left = current_code(args.secret)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{code}  (valid for {seconds_left} more seconds)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
