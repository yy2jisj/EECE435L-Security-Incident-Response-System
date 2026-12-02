"""API tests for registration, login and user management (success and failure)."""
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from common import config
from common.db import fetch_all
from database.init_db import ADMIN_PASSWORD

from .conftest import PASSWORD, login, set_status

NEW_USER = {"full_name": "Lina Haddad", "username": "lina", "email": "lina@example.com",
            "password": "LinaPass2026", "department": "Finance"}


def register(client, body=None, headers=None):
    return client.post("/users/register/AdamYahya", json=body or NEW_USER,
                       headers=headers or {})


# ----------------------------------------------------------------- register

def test_public_registration_creates_a_regular_user(client):
    response = register(client)
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["role"] == config.ROLE_USER and data["account_status"] == "Active"
    assert "password" not in data and "password_hash" not in data


@pytest.mark.parametrize("missing", ["full_name", "username", "email", "password",
                                     "department"])
def test_register_missing_field_is_400(client, missing):
    body = {k: v for k, v in NEW_USER.items() if k != missing}
    response = register(client, body)
    assert response.status_code == 400
    assert response.get_json() == {"status": "error",
                                   "message": f"Missing required fields: {missing}"}


def test_register_unknown_field_is_400(client):
    response = register(client, {**NEW_USER, "is_admin": True})
    assert response.status_code == 400
    assert "Unknown fields: is_admin" in response.get_json()["message"]


@pytest.mark.parametrize("raw, content_type", [
    ('{"username": "lina", ', "application/json"),       # malformed JSON
    ('["a", "list"]', "application/json"),                # JSON but not an object
    ("{}", "application/json"),                           # empty object
    ("username=lina", "application/x-www-form-urlencoded"),
])
def test_register_bad_body_is_400(client, raw, content_type):
    response = client.post("/users/register/AdamYahya", data=raw, content_type=content_type)
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_duplicate_username_any_case_is_409(client):
    assert register(client).status_code == 201
    response = register(client, {**NEW_USER, "username": "LINA", "email": "other@example.com"})
    assert response.status_code == 409
    assert response.get_json()["message"] == "Username already exists"


def test_duplicate_email_is_409(client):
    assert register(client).status_code == 201
    response = register(client, {**NEW_USER, "username": "lina2", "email": "LINA@example.com"})
    assert response.status_code == 409
    assert response.get_json()["message"] == "Email is already registered"


def test_privileged_role_without_token_is_401(client):
    response = register(client, {**NEW_USER, "role": config.ROLE_ANALYST})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer")


def test_privileged_role_by_non_admin_is_403(client, make_user):
    _, analyst = make_user("analyst1", config.ROLE_ANALYST)
    response = register(client, {**NEW_USER, "role": config.ROLE_AUDITOR}, analyst)
    assert response.status_code == 403


def test_admin_creates_analyst_without_mfa(client, admin_headers):
    """Backward compatible: only Security Administrator creation needs MFA."""
    response = register(client, {**NEW_USER, "role": config.ROLE_ANALYST}, admin_headers)
    assert response.status_code == 201


# -------------------------------------------------------------------- login

def test_login_by_username_or_email(client):
    register(client)
    by_name = login(client, "lina", NEW_USER["password"])
    by_email = client.post("/users/login/AdamYahya",
                           json={"email": "LINA@example.com", "password": NEW_USER["password"]})
    assert by_email.status_code == 200
    claims = jwt.decode(by_name["token"], config.SECRET_KEY, algorithms=["HS256"])
    assert claims["mfa"] is False and claims["amr"] == ["pwd"]
    assert by_name["mfa_enabled"] is False and by_name["user"]["last_login"]


def test_wrong_password_and_unknown_user_get_the_same_401(client):
    register(client)
    wrong = client.post("/users/login/AdamYahya",
                        json={"username": "lina", "password": "Nope12345"})
    unknown = client.post("/users/login/AdamYahya",
                          json={"username": "ghost", "password": "Nope12345"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json() == unknown.get_json()          # no username enumeration


@pytest.mark.parametrize("body, message", [
    ({"password": "x"}, "Provide a username or an email"),
    ({"username": "lina"}, "Missing required fields: password"),
    ({"username": "lina", "password": 123}, "password must be text"),
    ({"username": "lina", "password": "x", "otp": "1"}, "Unknown fields: otp"),
])
def test_login_bad_input_is_400(client, body, message):
    response = client.post("/users/login/AdamYahya", json=body)
    assert response.status_code == 400
    assert response.get_json()["message"] == message


@pytest.mark.parametrize("status", ["Suspended", "Inactive"])
def test_login_to_non_active_account_is_403(client, make_user, status):
    make_user("frozen", status=status)
    response = client.post("/users/login/AdamYahya",
                           json={"username": "frozen", "password": PASSWORD})
    assert response.status_code == 403
    assert response.get_json()["message"] == f"Account is {status.lower()}"


def test_failed_login_is_written_to_audit_log(client):
    client.post("/users/login/AdamYahya", json={"username": "admin", "password": "Wrong1234"})
    rows = fetch_all("SELECT action, severity_level FROM logs WHERE action = 'Failed login'")
    assert rows == [{"action": "Failed login", "severity_level": "Warning"}]


# ------------------------------------------------------------ tokens (401)

def make_jwt(user_id, minutes, key=None):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user_id), "role": config.ROLE_ADMIN, "iat": now,
                       "exp": now + timedelta(minutes=minutes)},
                      key or config.SECRET_KEY, algorithm="HS256")


@pytest.mark.parametrize("headers, message", [
    ({}, "Authentication required: send 'Authorization: Bearer <token>'"),
    ({"Authorization": "Basic YWRtaW46YWRtaW4="}, "Authentication required"),
    ({"Authorization": "Bearer not.a.jwt"}, "Invalid authentication token"),
    ({"Authorization": "Bearer " + make_jwt(1, 5, key="attacker-key")},
     "Invalid authentication token"),
    ({"Authorization": "Bearer " + make_jwt(1, -5)}, "Token has expired"),
    ({"Authorization": "Bearer " + make_jwt(999, 5)}, "Account no longer exists"),
])
def test_bad_or_missing_token_is_401(client, headers, message):
    response = client.get("/users/AdamYahya", headers=headers)
    assert response.status_code == 401
    assert response.get_json()["message"].startswith(message)
    assert response.headers["WWW-Authenticate"] == 'Bearer realm="service1"'


def test_token_of_suspended_account_is_403(client, make_user):
    user_id, headers = make_user("soon_frozen")
    set_status(user_id, "Suspended")
    assert client.get("/users/soon_frozen/AdamYahya", headers=headers).status_code == 403


# ------------------------------------------------------ read / update / delete

def test_role_rules_for_listing_users(client, admin_headers, make_user):
    _, auditor = make_user("auditor1", config.ROLE_AUDITOR)
    _, analyst = make_user("analyst1", config.ROLE_ANALYST)
    _, regular = make_user("regular1")
    assert client.get("/users/AdamYahya", headers=admin_headers).status_code == 200
    assert client.get("/users/AdamYahya", headers=auditor).status_code == 200
    assert client.get("/users/AdamYahya", headers=analyst).status_code == 403
    assert client.get("/users/AdamYahya", headers=regular).status_code == 403


def test_regular_user_sees_only_own_record(client, make_user):
    make_user("other")
    _, regular = make_user("regular1")
    assert client.get("/users/regular1/AdamYahya", headers=regular).status_code == 200
    other = client.get("/users/other/AdamYahya", headers=regular)
    missing = client.get("/users/nobody/AdamYahya", headers=regular)
    assert other.status_code == missing.status_code == 403      # cannot probe names


def test_unknown_user_is_404_for_admin(client, admin_headers):
    response = client.get("/users/nobody/AdamYahya", headers=admin_headers)
    assert response.status_code == 404
    assert response.get_json() == {"status": "error", "message": "User not found"}


def test_update_own_record_and_validation(client, make_user):
    user_id, headers = make_user("regular1")
    ok = client.put(f"/users/{user_id}/AdamYahya", headers=headers, json={"department": "HR"})
    assert ok.status_code == 200 and ok.get_json()["data"]["department"] == "HR"
    bad = client.put(f"/users/{user_id}/AdamYahya", headers=headers, json={"role": "Auditor"})
    assert bad.status_code == 400                     # role cannot be changed here
    other = client.put("/users/1/AdamYahya", headers=headers, json={"department": "HR"})
    assert other.status_code == 403


@pytest.mark.parametrize("user_id, status", [("abc", 400), ("0", 400), ("-3", 400),
                                             ("4040", 404)])
def test_update_bad_or_unknown_id(client, admin_headers, user_id, status):
    response = client.put(f"/users/{user_id}/AdamYahya", headers=admin_headers,
                          json={"department": "HR"})
    assert response.status_code == status


def test_update_to_taken_email_is_409(client, admin_headers, make_user):
    user_id, _ = make_user("regular1")
    response = client.put(f"/users/{user_id}/AdamYahya", headers=admin_headers,
                          json={"email": "admin@example.com"})
    assert response.status_code == 409


def test_delete_rules(client, admin_headers, make_user):
    user_id, regular = make_user("regular1")
    assert client.delete(f"/users/{user_id}/AdamYahya", headers=regular).status_code == 403
    assert client.delete("/users/1/AdamYahya", headers=admin_headers).status_code == 400
    assert client.delete(f"/users/{user_id}/AdamYahya", headers=admin_headers).status_code == 200
    assert client.delete(f"/users/{user_id}/AdamYahya", headers=admin_headers).status_code == 404


def test_admin_password_login_still_works(client):
    """The seeded admin keeps working for the other services' Sprint I flows."""
    assert login(client, "admin", ADMIN_PASSWORD)["token"]
