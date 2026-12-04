import os
import sqlite3

from flask import Flask, abort, g, jsonify
from werkzeug.security import check_password_hash, generate_password_hash

from common import config
from common.audit import log_event
from common.auth import authenticate, create_token, deny, roles_required
from common.db import get_connection
from common.errors import ApiError, ValidationError, register_error_handlers, success_response
from common.validators import (
    check_fields, clean_text, get_json_body, parse_id, validate_email,
)
from user_service import health, mfa, mfa_repository, rate_limit, repository
from user_service.errors import RetryLaterError, register_service1_error_handlers
from user_service.models import User

SERVICE = "users"
MAX_BODY_BYTES = 64 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
# Keep keys in their natural order instead of sorting every object of every
# response (Sprint II optimization 3: cheaper GET /users serialisation).
app.json.sort_keys = False
register_error_handlers(app)
register_service1_error_handlers(app)
app.after_request(rate_limit.add_headers)

_dummy_password_hash = None


def _check_password(user, password):
    """Compare a password with the stored hash in constant work.

    When the account does not exist, a dummy hash is checked anyway, so the
    response time does not reveal whether a username is registered.
    """
    global _dummy_password_hash
    if user is None:
        if _dummy_password_hash is None:
            _dummy_password_hash = generate_password_hash("no-such-account")
        check_password_hash(_dummy_password_hash, password)
        return False
    return check_password_hash(user["password_hash"], password)


def require_mfa_session(caller, action):
    """Step-up check: refuse unless this session completed the MFA step.

    :param caller: the authenticated user.
    :param action: what is being attempted, used in the message.
    :raises ApiError: 403 if the token was issued without a second factor.
    """
    claims = g.get("token_claims") or {}
    if claims.get("mfa") is not True:
        deny(caller,
             f"{action} requires a session verified with multi-factor "
             "authentication. Enable MFA (POST /users/mfa/setup/AdamYahya), "
             "then log in again and complete the MFA step", SERVICE)


def check_can_assign_role(role):
    """Decide who may create an account with this role.

    Regular User accounts are open to everyone. Every other role needs a
    Security Administrator token. Creating another Security Administrator also
    needs that token to come from an MFA-verified login.

    :param role: the role of the account being created.
    :return: the id of the administrator who is creating it, or None.
    """
    if role == config.ROLE_USER:
        return None

    caller = authenticate(SERVICE)
    if caller["role"] != config.ROLE_ADMIN:
        deny(caller, "Only a Security Administrator can create this role", SERVICE)
    if role == config.ROLE_ADMIN:
        require_mfa_session(caller, "Creating a Security Administrator account")
    return caller["user_id"]


@app.post("/users/register/AdamYahya")
@rate_limit.rate_limited("register", SERVICE)
def register():
    """Create a new user account

    Implemented by: Adam Yahya
    """
    data = get_json_body()
    check_fields(
        data,
        required=["full_name", "username", "email", "password", "department"],
        allowed=["role"],
    )
    user = User(
        data["full_name"], data["username"], data["email"],
        data["password"], data["department"], data.get("role", config.ROLE_USER),
    )

    # Cheap checks first: the password is only hashed by insert_user, once the
    # request is known to succeed (Sprint II optimization 1).
    if repository.username_exists(user.username):
        raise ApiError("Username already exists", 409)
    if repository.email_exists(user.email):
        raise ApiError("Email is already registered", 409)

    admin_id = check_can_assign_role(user.role)

    try:
        new_id = repository.insert_user(user)
    except sqlite3.IntegrityError:
        raise ApiError("Username or email already exists", 409)

    log_event(admin_id or new_id, "User created",
              f"Account '{user.username}' created with role {user.role}",
              "Information", SERVICE)
    return success_response("User registered successfully",
                            repository.get_by_id(new_id), 201)


@app.post("/users/login/AdamYahya")
@rate_limit.rate_limited("login", SERVICE)
def login():
    """Log in with a username or email and a password.

    Accounts without MFA receive a token straight away. Accounts with MFA
    enabled receive a short-lived ``mfa_token`` instead and must finish at
    ``POST /users/login/mfa/AdamYahya``.

    Implemented by: Adam Yahya
    """
    data = get_json_body()
    check_fields(data, required=["password"], allowed=["username", "email"])

    identifier = data.get("username") or data.get("email")
    if identifier is None:
        raise ValidationError("Provide a username or an email")
    identifier = clean_text(identifier, "username or email", max_length=254)

    password = data["password"]
    if not isinstance(password, str):
        raise ValidationError("password must be text")

    user = repository.find_for_login(identifier)

    if not _check_password(user, password):
        user_id = user["user_id"] if user else None
        log_event(user_id, "Failed login", f"Failed login attempt for '{identifier}'",
                  "Warning", SERVICE)
        raise ApiError("Invalid username or password", 401)

    if user["account_status"] != "Active":
        log_event(user["user_id"], "Failed login",
                  f"Login refused, account is {user['account_status']}",
                  "Warning", SERVICE)
        raise ApiError(f"Account is {user['account_status'].lower()}", 403)

    enrollment = mfa_repository.get_mfa(user["user_id"])
    if enrollment is not None and enrollment["status"] == "Enabled":
        return _start_mfa_challenge(user, enrollment)

    repository.update_last_login(user["user_id"])
    log_event(user["user_id"], "Successful login", f"'{user['username']}' logged in",
              "Information", SERVICE)
    return success_response("Login successful", {
        "token": create_token(user, {"mfa": False, "amr": ["pwd"]}),
        "token_type": "Bearer",
        "mfa_enabled": False,
        "user": repository.get_by_id(user["user_id"]),
    })


def _start_mfa_challenge(user, enrollment):
    """Second half of login for MFA users: issue a one-time challenge."""
    now = int(mfa.clock())
    if enrollment["locked_until"] and enrollment["locked_until"] > now:
        log_event(user["user_id"], "Failed login",
                  "Login refused, MFA is locked after repeated wrong codes",
                  "Warning", SERVICE)
        raise RetryLaterError(
            "Too many wrong verification codes. MFA is locked for this account; "
            "try again later", 429, enrollment["locked_until"] - now)

    challenge = mfa.new_challenge_token()
    mfa_repository.create_challenge(user["user_id"], mfa.hash_token(challenge),
                                    now + mfa.CHALLENGE_SECONDS)
    log_event(user["user_id"], "MFA challenge issued",
              f"Password accepted for '{user['username']}', waiting for the second factor",
              "Information", SERVICE)
    return success_response(
        "Password accepted. Complete the login with a code from your authenticator app",
        {
            "mfa_required": True,
            "mfa_token": challenge,
            "expires_in": mfa.CHALLENGE_SECONDS,
            "methods": ["code", "recovery_code"],
            "next": "POST /users/login/mfa/AdamYahya",
        },
    )


@app.post("/users/login/mfa/AdamYahya")
@rate_limit.rate_limited("mfa-verify", SERVICE)
def verify_mfa_login():
    """Finish an MFA login with a 6-digit code or a one-time recovery code.

    Body: ``{"mfa_token": "...", "code": "123456"}`` or
    ``{"mfa_token": "...", "recovery_code": "XXXXX-XXXXX"}``.

    Implemented by: Adam Yahya
    """
    data = get_json_body()
    check_fields(data, required=["mfa_token"], allowed=["code", "recovery_code"])
    has_code = data.get("code") not in (None, "")
    has_recovery = data.get("recovery_code") not in (None, "")
    if has_code == has_recovery:
        raise ValidationError("Send exactly one of code or recovery_code")

    challenge = mfa.validate_challenge_token(data["mfa_token"])
    code = mfa.validate_code(data["code"]) if has_code else None
    recovery = mfa.validate_recovery_code(data["recovery_code"]) if has_recovery else None

    outcome = _check_second_factor(challenge, code, recovery, int(mfa.clock()))
    result, user = outcome["result"], outcome.get("user")
    user_id = user["user_id"] if user else outcome.get("user_id")

    if result == "invalid_challenge":
        log_event(user_id, "Failed MFA verification",
                  "MFA challenge was unknown, expired or already used", "Warning", SERVICE)
        raise ApiError("MFA challenge is invalid, expired or already used. "
                       "Log in again with your password", 401)
    if result == "inactive":
        raise ApiError(f"Account is {user['account_status'].lower()}", 403)
    if result in ("locked", "locked_now"):
        if result == "locked_now":
            log_event(user_id, "MFA locked",
                      f"MFA locked for {mfa.LOCKOUT_SECONDS // 60} minutes after "
                      f"{mfa.LOCKOUT_THRESHOLD} wrong codes", "Critical", SERVICE)
        raise RetryLaterError(
            "Too many wrong verification codes. MFA is locked for this account; "
            "try again later", 429, outcome["retry_after"])
    if result == "burned":
        log_event(user_id, "Failed MFA verification",
                  "Challenge closed after too many wrong codes", "Warning", SERVICE)
        raise ApiError("Too many wrong codes for this login. Log in again with "
                       "your password", 429)
    if result == "wrong":
        log_event(user_id, "Failed MFA verification",
                  f"Wrong {outcome['method'].replace('_', ' ')} submitted", "Warning", SERVICE)
        raise ApiError(f"Invalid verification code. {outcome['remaining']} attempt(s) "
                       "left for this login", 401)

    method = outcome["method"]
    repository.update_last_login(user_id)
    if method == "recovery_code":
        log_event(user_id, "Recovery code used",
                  f"'{user['username']}' logged in with a recovery code "
                  f"({outcome['recovery_codes_remaining']} left)", "Warning", SERVICE)
    log_event(user_id, "Successful login",
              f"'{user['username']}' logged in with MFA ({method})", "Information", SERVICE)
    return success_response("Login successful", {
        "token": create_token(user, {"mfa": True, "amr": ["pwd", "otp"],
                                     "mfa_method": method}),
        "token_type": "Bearer",
        "mfa_enabled": True,
        "mfa_method": method,
        "recovery_codes_remaining": outcome["recovery_codes_remaining"],
        "user": repository.get_by_id(user_id),
    })


def _check_second_factor(challenge, code, recovery_code, now):
    """Check a challenge and code inside one write transaction.

    The outcome is returned rather than raised, so the attempt counters are
    committed even when the code is wrong.
    """
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = mfa_repository.get_challenge(mfa.hash_token(challenge), conn)
        if row is None or row["consumed_at"] is not None or row["expires_at"] <= now:
            return {"result": "invalid_challenge", "user_id": row and row["user_id"]}

        challenge_id, user_id = row["challenge_id"], row["user_id"]
        user = repository.get_by_id(user_id, conn)
        enrollment = mfa_repository.get_mfa(user_id, conn)
        if user is None or enrollment is None or enrollment["status"] != "Enabled":
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "invalid_challenge", "user_id": user_id}
        if user["account_status"] != "Active":
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "inactive", "user": user}
        if enrollment["locked_until"] and enrollment["locked_until"] > now:
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "locked", "user": user,
                    "retry_after": enrollment["locked_until"] - now}

        step = None
        if code is not None:
            method = "code"
            seed = mfa.derive_seed(user_id, enrollment["seed_salt"])
            step = mfa.match_totp(seed, code, enrollment["last_used_step"], now)
            accepted = step is not None
        else:
            method = "recovery_code"
            accepted = mfa_repository.use_recovery_code(
                user_id, mfa.hash_recovery_code(recovery_code), conn)

        if accepted:
            mfa_repository.record_success(user_id, step, conn)
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "ok", "user": user, "method": method,
                    "recovery_codes_remaining":
                        mfa_repository.count_unused_recovery_codes(user_id, conn)}

        failures = mfa_repository.record_failure(
            user_id, mfa.LOCKOUT_THRESHOLD, now + mfa.LOCKOUT_SECONDS, conn)
        attempts = mfa_repository.count_challenge_failure(challenge_id, conn)
        if failures >= mfa.LOCKOUT_THRESHOLD:
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "locked_now", "user": user,
                    "retry_after": mfa.LOCKOUT_SECONDS}
        if attempts >= mfa.MAX_CHALLENGE_ATTEMPTS:
            mfa_repository.consume_challenge(challenge_id, now, conn)
            return {"result": "burned", "user": user}
        return {"result": "wrong", "user": user, "method": method,
                "remaining": mfa.MAX_CHALLENGE_ATTEMPTS - attempts}


@app.post("/users/mfa/setup/AdamYahya")
@rate_limit.rate_limited("mfa-setup", SERVICE)
def setup_mfa():
    """Start MFA enrollment for the logged-in user.

    The current password is asked again, so a stolen token alone cannot
    attach an attacker's authenticator to the account. Returns the secret and
    an ``otpauth://`` URI; MFA is only switched on after
    ``POST /users/mfa/activate/AdamYahya`` with a valid code.

    Implemented by: Adam Yahya
    """
    caller = authenticate(SERVICE)
    data = get_json_body()
    check_fields(data, required=["password"])
    if not isinstance(data["password"], str):
        raise ValidationError("password must be text")
    account = repository.find_for_login(caller["username"])
    if not _check_password(account, data["password"]):
        log_event(caller["user_id"], "Failed MFA enrollment",
                  "Wrong password given to start MFA enrollment", "Warning", SERVICE)
        raise ApiError("Password is incorrect", 401)

    enrollment = mfa_repository.get_mfa(caller["user_id"])
    if enrollment is not None and enrollment["status"] == "Enabled":
        raise ApiError("MFA is already enabled for this account. A Security "
                       "Administrator must reset it before you enroll again", 409)

    salt = mfa.new_salt()
    mfa_repository.start_enrollment(caller["user_id"], salt)
    secret = mfa.seed_to_base32(mfa.derive_seed(caller["user_id"], salt))
    log_event(caller["user_id"], "MFA enrollment started",
              f"'{caller['username']}' started MFA enrollment", "Information", SERVICE)
    return success_response(
        "MFA enrollment started. Add the secret to an authenticator app, then "
        "confirm it with a code",
        {
            "secret": secret,
            "otpauth_uri": mfa.provisioning_uri(secret, caller["username"]),
            "issuer": mfa.ISSUER,
            "account": caller["username"],
            "algorithm": mfa.ALGORITHM,
            "digits": mfa.DIGITS,
            "period": mfa.PERIOD_SECONDS,
            "next": "POST /users/mfa/activate/AdamYahya",
        },
        201,
    )


@app.post("/users/mfa/activate/AdamYahya")
@rate_limit.rate_limited("mfa-setup", SERVICE)
def activate_mfa():
    """Confirm enrollment with a code from the app and switch MFA on.

    Returns 10 one-time recovery codes. They are shown only this once.

    Implemented by: Adam Yahya
    """
    caller = authenticate(SERVICE)
    data = get_json_body()
    check_fields(data, required=["code"])
    code = mfa.validate_code(data["code"])

    enrollment = mfa_repository.get_mfa(caller["user_id"])
    if enrollment is None:
        raise ApiError("No MFA enrollment in progress. Start with "
                       "POST /users/mfa/setup/AdamYahya", 409)
    if enrollment["status"] == "Enabled":
        raise ApiError("MFA is already enabled for this account", 409)

    seed = mfa.derive_seed(caller["user_id"], enrollment["seed_salt"])
    step = mfa.match_totp(seed, code)
    if step is None:
        log_event(caller["user_id"], "Failed MFA enrollment",
                  "Wrong code given to activate MFA", "Warning", SERVICE)
        raise ValidationError("Invalid verification code. Check the time on your "
                              "device and use the newest code")

    recovery_codes = mfa.generate_recovery_codes()
    with get_connection() as conn:
        mfa_repository.enable(caller["user_id"], step,
                              [mfa.hash_recovery_code(c) for c in recovery_codes], conn)
    log_event(caller["user_id"], "MFA enabled",
              f"'{caller['username']}' enabled MFA", "Information", SERVICE)
    return success_response(
        "MFA enabled. Store the recovery codes somewhere safe: they are shown "
        "only once. Log in again to get an MFA-verified session",
        {"mfa_enabled": True, "recovery_codes": recovery_codes},
    )


@app.get("/users/mfa/status/AdamYahya")
def mfa_status():
    """Show the caller's MFA state and whether this session used MFA.

    Implemented by: Adam Yahya
    """
    caller = authenticate(SERVICE)
    enrollment = mfa_repository.get_mfa(caller["user_id"])
    enabled = enrollment is not None and enrollment["status"] == "Enabled"
    claims = g.get("token_claims") or {}
    return success_response("MFA status retrieved successfully", {
        "user_id": caller["user_id"],
        "username": caller["username"],
        "mfa_enabled": enabled,
        "enrollment_pending": enrollment is not None and not enabled,
        "enabled_at": enrollment["enabled_at"] if enabled else None,
        "recovery_codes_remaining":
            mfa_repository.count_unused_recovery_codes(caller["user_id"]) if enabled else 0,
        "session_verified_with_mfa": claims.get("mfa") is True,
    })


@app.delete("/users/<user_id>/mfa/AdamYahya")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def reset_mfa(user_id):
    """Remove a user's MFA, for example after a lost phone.

    Security Administrator only, from an MFA-verified session.

    Implemented by: Adam Yahya
    """
    caller = g.current_user
    require_mfa_session(caller, "Resetting a user's MFA")
    user_id = parse_id(user_id, "user id")

    user = repository.get_by_id(user_id)
    if user is None:
        raise ApiError("User not found", 404)
    if mfa_repository.get_mfa(user_id) is None:
        raise ApiError("This user has no MFA enrollment", 404)

    with get_connection() as conn:
        mfa_repository.remove(user_id, conn)
    log_event(caller["user_id"], "MFA reset",
              f"MFA removed from '{user['username']}' (id {user_id})", "Warning", SERVICE)
    return success_response("MFA reset successfully. The user can enroll again",
                            {"user_id": user_id, "mfa_enabled": False})


@app.get("/users/health/live/AdamYahya")
def health_live():
    """Liveness probe: the process is up and answering HTTP.

    Implemented by: Adam Yahya
    """
    response = jsonify(health.liveness())
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/users/health/ready/AdamYahya")
def health_ready():
    """Readiness probe: 200 when every required dependency works, else 503.

    Implemented by: Adam Yahya
    """
    body, status = health.readiness()
    response = jsonify(body)
    response.headers["Cache-Control"] = "no-store"
    if status == 503:
        response.headers["Retry-After"] = "30"
    return response, status


@app.get("/users/diagnostics/fault/AdamYahya")
def fault_injection():
    """Raise an unexpected error on purpose to demonstrate HTTP 500 handling.

    Disabled (404) unless the environment sets SERVICE1_FAULT_INJECTION=1.

    Implemented by: Adam Yahya
    """
    if os.environ.get("SERVICE1_FAULT_INJECTION") != "1":
        abort(404)
    raise RuntimeError(f"Injected fault while reading the database at {config.DB_PATH}")


@app.get("/users/AdamYahya")
@rate_limit.rate_limited("list-users", SERVICE)
@roles_required(config.ROLE_ADMIN, config.ROLE_AUDITOR, service=SERVICE)
def get_all_users():
    """Return every registered user (Security Administrator and Auditor only).

    Implemented by: Adam Yahya
    """
    return success_response("Users retrieved successfully", repository.get_all())


@app.get("/users/<username>/AdamYahya")
def get_user(username):
    """Return one user by username.

    Administrators and auditors may view anyone. A Regular User may only view
    their own record. Analysts have no user management access.

    Implemented by: Adam Yahya
    """
    caller = authenticate(SERVICE)
    if caller["role"] == config.ROLE_ANALYST:
        deny(caller, "User does not have permission to perform this operation", SERVICE)

    user = repository.get_by_username(username)
    if caller["role"] == config.ROLE_USER and (
        user is None or user["user_id"] != caller["user_id"]
    ):
        # Same answer whether the user exists or not, so names cannot be probed.
        deny(caller, "You can only view your own user information", SERVICE)
    if user is None:
        raise ApiError("User not found", 404)
    return success_response("User retrieved successfully", user)


@app.put("/users/<user_id>/AdamYahya")
def update_user(user_id):
    """Update full_name, email and/or department of a user.

    A Security Administrator may update anyone. A Regular User may only update
    their own record.

    Implemented by: Adam Yahya
    """
    caller = authenticate(SERVICE)
    if caller["role"] not in (config.ROLE_ADMIN, config.ROLE_USER):
        deny(caller, "User does not have permission to perform this operation", SERVICE)

    user_id = parse_id(user_id, "user id")
    if caller["role"] == config.ROLE_USER and user_id != caller["user_id"]:
        deny(caller, "You can only update your own user information", SERVICE)

    data = get_json_body()
    check_fields(data, allowed=["full_name", "email", "department"])

    if repository.get_by_id(user_id) is None:
        raise ApiError("User not found", 404)

    fields = {}
    if "full_name" in data:
        fields["full_name"] = clean_text(data["full_name"], "full_name", max_length=100)
    if "email" in data:
        fields["email"] = validate_email(data["email"])
    if "department" in data:
        fields["department"] = clean_text(data["department"], "department", max_length=100)

    if "email" in fields and repository.email_taken_by_other(fields["email"], user_id):
        raise ApiError("Email is already registered", 409)

    try:
        repository.update_user(user_id, fields)
    except sqlite3.IntegrityError:
        raise ApiError("Email is already registered", 409)

    log_event(caller["user_id"], "User updated",
              f"User {user_id} updated fields: {', '.join(fields)}",
              "Information", SERVICE)
    return success_response("User updated successfully", repository.get_by_id(user_id))


@app.delete("/users/<user_id>/AdamYahya")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def delete_user(user_id):
    """Delete a user account (Security Administrator only).

    Implemented by: Adam Yahya
    """
    caller = g.current_user
    user_id = parse_id(user_id, "user id")

    user = repository.get_by_id(user_id)
    if user is None:
        raise ApiError("User not found", 404)
    if user_id == caller["user_id"]:
        raise ApiError("You cannot delete your own account", 400)

    try:
        repository.delete_user(user_id)
    except sqlite3.IntegrityError:
        raise ApiError(
            "User is still referenced by assets, incidents or other records "
            "and cannot be deleted", 409)

    log_event(caller["user_id"], "User deleted",
              f"Account '{user['username']}' (id {user_id}) deleted",
              "Warning", SERVICE)
    return success_response("User deleted successfully")


if __name__ == "__main__":
    app.run(host=os.environ.get("SERVICE1_HOST", "127.0.0.1"),
            port=int(os.environ.get("SERVICE1_PORT", config.PORTS["users"])))
