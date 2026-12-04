"""API tests for the MFA enhancement: enrollment, verification and enforcement."""
import jwt
import pytest

from common import config
from common.db import fetch_all, fetch_one
from database.init_db import ADMIN_PASSWORD
from user_service import mfa

from .conftest import PASSWORD, bearer, enroll, login, set_status, start_mfa_login

pytestmark = pytest.mark.mfa

NEW_ADMIN = {"full_name": "Second Admin", "username": "admin2", "email": "admin2@example.com",
             "password": "Admin2Pass99", "department": "IT Security",
             "role": config.ROLE_ADMIN}


def verify(client, challenge, **factor):
    return client.post("/users/login/mfa/AdamYahya", json={"mfa_token": challenge, **factor})


# --------------------------------------------------------------- enrollment

def test_setup_needs_a_token(client):
    response = client.post("/users/mfa/setup/AdamYahya", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 401


def test_setup_needs_the_current_password(client, admin_headers):
    response = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                           json={"password": "WrongPass123"})
    assert response.status_code == 401
    assert response.get_json()["message"] == "Password is incorrect"
    missing = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers, json={"x": 1})
    assert missing.status_code == 400


def test_setup_returns_secret_and_otpauth_uri(client, admin_headers):
    response = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                           json={"password": ADMIN_PASSWORD})
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert len(data["secret"]) == 32
    assert data["otpauth_uri"].startswith("otpauth://totp/Security%20Incident%20System:admin?")
    assert (data["digits"], data["period"], data["algorithm"]) == (6, 30, "SHA1")
    row = fetch_one("SELECT * FROM user_mfa WHERE user_id = 1")
    assert row["status"] == "Pending"
    assert data["secret"] not in str(row)               # the seed is not stored


def test_mfa_is_not_active_before_activation(client, admin_headers):
    client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                json={"password": ADMIN_PASSWORD})
    assert "token" in login(client, "admin", ADMIN_PASSWORD)    # still password-only


def test_activate_without_setup_is_409(client, admin_headers):
    response = client.post("/users/mfa/activate/AdamYahya", headers=admin_headers,
                           json={"code": "123456"})
    assert response.status_code == 409


@pytest.mark.parametrize("code, status", [("000000", 400), ("12345", 400), (123456, 400)])
def test_activate_with_wrong_or_malformed_code_is_400(client, admin_headers, clock, code, status):
    client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                json={"password": ADMIN_PASSWORD})
    response = client.post("/users/mfa/activate/AdamYahya", headers=admin_headers,
                           json={"code": code})
    assert response.status_code == status
    assert fetch_one("SELECT status FROM user_mfa WHERE user_id = 1")["status"] == "Pending"


def test_activation_returns_ten_recovery_codes_stored_hashed(mfa_admin):
    codes = mfa_admin["recovery_codes"]
    assert len(codes) == 10
    stored = [row["code_hash"] for row in fetch_all("SELECT code_hash FROM mfa_recovery_codes")]
    assert len(stored) == 10 and not set(codes) & set(stored)


def test_setup_again_when_enabled_is_409(client, admin_headers, mfa_admin):
    response = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                           json={"password": ADMIN_PASSWORD})
    assert response.status_code == 409


def test_restarting_setup_replaces_the_pending_secret(client, admin_headers):
    first = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                        json={"password": ADMIN_PASSWORD}).get_json()["data"]["secret"]
    second = client.post("/users/mfa/setup/AdamYahya", headers=admin_headers,
                         json={"password": ADMIN_PASSWORD}).get_json()["data"]["secret"]
    assert first != second


# ------------------------------------------------------------ verification

def test_password_login_now_returns_a_challenge_not_a_token(client, mfa_admin):
    data = login(client, "admin", ADMIN_PASSWORD)
    assert data["mfa_required"] is True and "token" not in data
    assert data["expires_in"] == 300


def test_correct_code_completes_login_with_mfa_claims(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    response = verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now))
    assert response.status_code == 200
    claims = jwt.decode(response.get_json()["data"]["token"], config.SECRET_KEY,
                        algorithms=["HS256"])
    assert claims["mfa"] is True and claims["amr"] == ["pwd", "otp"]


def test_code_from_previous_step_is_accepted_for_clock_drift(client, mfa_admin, clock):
    clock.advance(mfa.PERIOD_SECONDS)
    challenge = start_mfa_login(client)
    code = mfa.totp(mfa_admin["seed"], clock.now - mfa.PERIOD_SECONDS)
    assert verify(client, challenge, code=code).status_code == 200


def test_code_two_steps_old_is_rejected(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    code = mfa.totp(mfa_admin["seed"], clock.now - 2 * mfa.PERIOD_SECONDS)
    assert verify(client, challenge, code=code).status_code == 401


def test_same_code_cannot_be_replayed(client, mfa_admin, clock):
    code = mfa.totp(mfa_admin["seed"], clock.now)
    assert verify(client, start_mfa_login(client), code=code).status_code == 200
    replay = verify(client, start_mfa_login(client), code=code)
    assert replay.status_code == 401


def test_wrong_code_counts_down_then_closes_the_challenge(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    for remaining in (4, 3, 2, 1):
        response = verify(client, challenge, code="000000")
        assert response.status_code == 401
        assert f"{remaining} attempt(s) left" in response.get_json()["message"]
    fifth = verify(client, challenge, code="000000")
    assert fifth.status_code == 429
    good = verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now))
    assert good.status_code == 401                   # challenge is closed for good


def test_expired_challenge_is_401(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    clock.advance(mfa.CHALLENGE_SECONDS + 1)
    response = verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now))
    assert response.status_code == 401
    assert "expired" in response.get_json()["message"]


def test_used_or_unknown_challenge_is_401(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    assert verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now)).status_code == 200
    clock.advance(mfa.PERIOD_SECONDS)
    again = verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now))
    assert again.status_code == 401
    assert verify(client, "x" * 43, code="123456").status_code == 401


def test_new_password_login_cancels_the_previous_challenge(client, mfa_admin, clock):
    old = start_mfa_login(client)
    start_mfa_login(client)
    assert verify(client, old, code=mfa.totp(mfa_admin["seed"], clock.now)).status_code == 401


@pytest.mark.parametrize("factor", [{}, {"code": "123456", "recovery_code": "ABCDE-FGHJK"}])
def test_exactly_one_factor_must_be_sent(client, mfa_admin, factor):
    response = verify(client, start_mfa_login(client), **factor)
    assert response.status_code == 400
    assert response.get_json()["message"] == "Send exactly one of code or recovery_code"


def test_recovery_code_works_once(client, mfa_admin):
    code = mfa_admin["recovery_codes"][0]
    first = verify(client, start_mfa_login(client), recovery_code=code.lower())
    assert first.status_code == 200
    assert first.get_json()["data"]["recovery_codes_remaining"] == 9
    second = verify(client, start_mfa_login(client), recovery_code=code)
    assert second.status_code == 401


def test_challenge_token_is_not_an_access_token(client, mfa_admin):
    challenge = start_mfa_login(client)
    assert client.get("/users/AdamYahya", headers=bearer(challenge)).status_code == 401


def test_account_suspended_between_steps_is_403(client, mfa_admin, clock):
    challenge = start_mfa_login(client)
    set_status(1, "Suspended")
    response = verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now))
    assert response.status_code == 403


def test_ten_wrong_codes_lock_mfa_with_retry_after(client, mfa_admin, clock, monkeypatch):
    # This test is about the per-account MFA lockout, so the per-IP request
    # limit (tested in test_rate_limit.py) is raised out of the way.
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_MFA_VERIFY", "100/60")
    for _ in range(2):                                 # 2 challenges x 5 wrong codes
        challenge = start_mfa_login(client)
        for _ in range(5):
            last = verify(client, challenge, code="000000")
    assert last.status_code == 429
    assert int(last.headers["Retry-After"]) == mfa.LOCKOUT_SECONDS
    locked_login = client.post("/users/login/AdamYahya",
                               json={"username": "admin", "password": ADMIN_PASSWORD})
    assert locked_login.status_code == 429 and "Retry-After" in locked_login.headers
    clock.advance(mfa.LOCKOUT_SECONDS + 1)
    challenge = start_mfa_login(client)
    assert verify(client, challenge, code=mfa.totp(mfa_admin["seed"], clock.now)).status_code == 200


def test_mfa_events_are_audited(client, mfa_admin, clock):
    verify(client, start_mfa_login(client), code="000000")
    actions = {row["action"] for row in fetch_all("SELECT action FROM logs")}
    assert {"MFA enrollment started", "MFA enabled", "MFA challenge issued",
            "Failed MFA verification"} <= actions


# ---------------------------------------------------- enforcement (step-up)

def test_creating_admin_without_mfa_session_is_403(client, admin_headers):
    response = client.post("/users/register/AdamYahya", headers=admin_headers, json=NEW_ADMIN)
    assert response.status_code == 403
    assert "multi-factor authentication" in response.get_json()["message"]


def test_creating_admin_with_mfa_session_is_201(client, mfa_admin_headers):
    response = client.post("/users/register/AdamYahya", headers=mfa_admin_headers,
                           json=NEW_ADMIN)
    assert response.status_code == 201


def test_old_password_only_token_stays_below_mfa_level(client, admin_headers, mfa_admin):
    """A token issued before MFA was enabled cannot be used for step-up actions."""
    response = client.post("/users/register/AdamYahya", headers=admin_headers, json=NEW_ADMIN)
    assert response.status_code == 403


def test_status_reports_enrollment_and_session_level(client, admin_headers,
                                                     mfa_admin_headers):
    plain = client.get("/users/mfa/status/AdamYahya", headers=admin_headers).get_json()["data"]
    strong = client.get("/users/mfa/status/AdamYahya", headers=mfa_admin_headers).get_json()["data"]
    assert plain["mfa_enabled"] is strong["mfa_enabled"] is True
    assert plain["session_verified_with_mfa"] is False
    assert strong["session_verified_with_mfa"] is True
    assert strong["recovery_codes_remaining"] == 10


def test_reset_rules(client, admin_headers, make_user, mfa_admin_headers, clock):
    user_id, user_headers = make_user("regular1")
    enroll(client, user_headers, PASSWORD, clock)
    path = f"/users/{user_id}/mfa/AdamYahya"
    assert client.delete(path, headers=user_headers).status_code == 403       # not admin
    assert client.delete(path, headers=admin_headers).status_code == 403      # no MFA session
    assert client.delete("/users/4040/mfa/AdamYahya",
                         headers=mfa_admin_headers).status_code == 404        # no such user
    assert client.delete(path, headers=mfa_admin_headers).status_code == 200
    assert client.delete(path, headers=mfa_admin_headers).status_code == 404  # nothing left
    assert "token" in login(client, "regular1", PASSWORD)                     # password only


def test_deleting_a_user_removes_their_mfa_rows(client, make_user, admin_headers, clock):
    user_id, headers = make_user("regular1")
    enroll(client, headers, PASSWORD, clock)
    assert client.delete(f"/users/{user_id}/AdamYahya", headers=admin_headers).status_code == 200
    assert fetch_one("SELECT * FROM user_mfa WHERE user_id = ?", (user_id,)) is None
