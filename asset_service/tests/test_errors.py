"""HTTP status codes and error handling (Sprint II requirement 5).

400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found,
500 Internal Server Error and 503 Service Unavailable, plus the extra
codes the framework produces (405, 413) and the 409 used by delete.
"""
import logging
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from common import config
from common.db import execute
from asset_service.errors import is_database_unavailable

pytestmark = pytest.mark.errors
URL = "/assets/AdamYahya"


def expired_token():
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": "1", "iat": now - timedelta(hours=2),
                       "exp": now - timedelta(hours=1)}, config.SECRET_KEY, algorithm="HS256")


def token_for(user_id, secret=None):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user_id), "iat": now, "exp": now + timedelta(hours=1)},
                      secret or config.SECRET_KEY, algorithm="HS256")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


# ---- 400 ----------------------------------------------------------------------
def test_400_has_a_clear_json_body(client, admin_headers):
    response = client.post(URL, json={"asset_name": "x"}, headers=admin_headers)
    assert response.status_code == 400
    body = response.get_json()
    assert body["status"] == "error" and body["message"].startswith("Missing required fields")
    assert set(body) == {"status", "message"}


# ---- 401 ----------------------------------------------------------------------
@pytest.mark.parametrize("headers,message", [
    ({}, "Authentication required: send 'Authorization: Bearer <token>'"),
    ({"Authorization": "Basic abc"},
     "Authentication required: send 'Authorization: Bearer <token>'"),
    ({"Authorization": "Bearer"}, "Authentication required: send 'Authorization: Bearer <token>'"),
    (bearer("not-a-jwt"), "Invalid authentication token"),
    (bearer(token_for(1, secret="wrong-secret-key-that-is-long-enough-32b")),
     "Invalid authentication token"),
    (bearer(expired_token()), "Token has expired, please log in again"),
    (bearer(token_for(4242)), "Account no longer exists"),
])
def test_401_without_valid_credentials(client, headers, message):
    response = client.get(URL, headers=headers)
    assert response.status_code == 401
    assert response.get_json() == {"status": "error", "message": message}
    assert response.headers["WWW-Authenticate"] == 'Bearer realm="service2"'


def test_401_on_every_protected_route(client):
    for method, path in (("post", URL), ("get", URL), ("get", "/assets/1/AdamYahya"),
                         ("get", "/assets/search/AdamYahya?asset_name=a"),
                         ("put", "/assets/1/AdamYahya"), ("delete", "/assets/1/AdamYahya")):
        assert getattr(client, method)(path).status_code == 401, (method, path)


# ---- 403 ----------------------------------------------------------------------
def test_403_for_a_role_that_is_not_allowed(client, analyst_headers, asset_payload):
    response = client.post(URL, json=asset_payload, headers=analyst_headers)
    assert response.status_code == 403
    assert response.get_json() == {
        "status": "error", "message": "User does not have permission to perform this operation"}
    assert "WWW-Authenticate" not in response.headers


def test_403_for_a_suspended_account(client):
    user_id = execute(
        "INSERT INTO users (full_name, username, email, password_hash, department, role, "
        "account_status) VALUES ('S U', 'susp', 's@example.test', 'x', 'IT', "
        "'Security Administrator', 'Suspended')")
    response = client.get(URL, headers=bearer(token_for(user_id)))
    assert response.status_code == 403
    assert response.get_json()["message"] == "Account is suspended"


def test_401_versus_403_versus_404_are_distinct(client, analyst_headers, admin_headers):
    """No token -> 401; token but not allowed -> 403; allowed but absent -> 404."""
    assert client.get("/assets/9/AdamYahya").status_code == 401
    assert client.put("/assets/9/AdamYahya", json={"status": "Active"},
                      headers=analyst_headers).status_code == 403
    assert client.get("/assets/9/AdamYahya", headers=admin_headers).status_code == 404


# ---- 404 / 405 / 413 ----------------------------------------------------------
def test_404_unknown_resource_and_unknown_route(client, admin_headers):
    asset = client.get("/assets/12345/AdamYahya", headers=admin_headers)
    assert asset.status_code == 404 and asset.get_json()["message"] == "Asset not found"
    route = client.get("/assets/no/such/route/AdamYahya")
    assert route.status_code == 404
    assert route.get_json() == {"status": "error", "message": "Resource not found"}


def test_405_wrong_method(client):
    response = client.patch("/assets/1/AdamYahya", json={})
    assert response.status_code == 405
    assert response.get_json()["message"] == "Method not allowed for this endpoint"


def test_413_body_too_large(client, admin_headers, asset_payload):
    asset_payload["asset_name"] = "x" * (70 * 1024)
    response = client.post(URL, json=asset_payload, headers=admin_headers)
    assert response.status_code == 413
    assert response.get_json()["status"] == "error"


# ---- 500 ----------------------------------------------------------------------
def test_fault_injection_route_is_hidden_by_default(client):
    assert client.get("/assets/diagnostics/fault/AdamYahya").status_code == 404


def test_500_hides_internal_details_but_logs_them(client, monkeypatch, caplog):
    monkeypatch.setenv("SERVICE2_FAULT_INJECTION", "1")
    with caplog.at_level(logging.ERROR):
        response = client.get("/assets/diagnostics/fault/AdamYahya")
    assert response.status_code == 500
    body = response.get_json()
    assert set(body) == {"status", "message", "error_id"}
    text = response.get_data(as_text=True)
    for secret in ("Traceback", "RuntimeError", config.DB_PATH, config.SECRET_KEY):
        assert secret not in text
    assert body["error_id"] in caplog.text and "RuntimeError" in caplog.text


def test_unexpected_exception_in_a_view_is_500(client, admin_headers, monkeypatch):
    from asset_service import repository

    def broken(*args, **kwargs):
        raise ZeroDivisionError("secret internals /srv/app/asset.py")
    monkeypatch.setattr(repository, "get_all", broken)
    response = client.get(URL, headers=admin_headers)
    assert response.status_code == 500
    assert "secret internals" not in response.get_data(as_text=True)


def test_sql_programming_error_stays_500_not_503(client, admin_headers, monkeypatch):
    import sqlite3
    from asset_service import repository

    def bad_sql(*args, **kwargs):
        raise sqlite3.OperationalError("no such column: nonsense")
    monkeypatch.setattr(repository, "get_all", bad_sql)
    response = client.get(URL, headers=admin_headers)
    assert response.status_code == 500
    assert "nonsense" not in response.get_data(as_text=True)


# ---- 503 ----------------------------------------------------------------------
def test_503_when_the_database_is_unavailable(client, admin_headers, monkeypatch, tmp_path):
    token_headers = admin_headers            # the token is valid, only the database goes away
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "missing-dir" / "assets.db"))
    response = client.get(URL, headers=token_headers)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    body = response.get_json()
    assert body["message"].startswith("The asset database is temporarily unavailable")
    assert "error_id" in body
    assert "missing-dir" not in response.get_data(as_text=True)


def test_503_when_another_service_is_unavailable(client, admin_headers, monkeypatch):
    """ApiError(503) raised by any code path keeps its status and gets Retry-After."""
    from common.errors import ApiError
    from asset_service import repository

    def down(*args, **kwargs):
        raise ApiError("The users service is unavailable", 503)
    monkeypatch.setattr(repository, "get_all", down)
    response = client.get(URL, headers=admin_headers)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    assert response.get_json()["message"] == "The users service is unavailable"


def test_database_error_classification():
    import sqlite3
    assert is_database_unavailable(sqlite3.OperationalError("database is locked"))
    assert is_database_unavailable(sqlite3.OperationalError("unable to open database file"))
    assert not is_database_unavailable(sqlite3.OperationalError("no such table: assets"))


# ---- 409 ----------------------------------------------------------------------
def test_409_is_a_conflict_not_a_server_error(client, admin_headers, make_asset):
    from asset_service.tests.helpers import add_vulnerability
    asset = make_asset()
    add_vulnerability(asset["asset_id"])
    response = client.delete(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers)
    assert response.status_code == 409
