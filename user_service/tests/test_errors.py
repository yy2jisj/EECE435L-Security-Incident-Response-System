"""Tests for HTTP status codes and error handling (Sprint II requirement 5)."""
import logging
import sqlite3

import pytest

from common import config
from user_service import repository
from user_service.errors import RetryLaterError, is_database_unavailable

pytestmark = pytest.mark.errors


def test_unknown_route_is_404_json(client):
    response = client.get("/users/no/such/route/AdamYahya")
    assert response.status_code == 404
    assert response.get_json() == {"status": "error", "message": "Resource not found"}


def test_wrong_method_is_405_json(client):
    response = client.patch("/users/login/AdamYahya", json={})
    assert response.status_code == 405
    assert response.get_json()["message"] == "Method not allowed for this endpoint"


def test_oversized_body_is_413(client):
    big = {"full_name": "x" * (70 * 1024)}
    response = client.post("/users/register/AdamYahya", json=big)
    assert response.status_code == 413
    assert response.get_json()["status"] == "error"


def test_fault_injection_route_is_hidden_by_default(client):
    assert client.get("/users/diagnostics/fault/AdamYahya").status_code == 404


def test_unexpected_error_is_500_without_internal_details(client, monkeypatch, caplog):
    monkeypatch.setenv("SERVICE1_FAULT_INJECTION", "1")
    with caplog.at_level(logging.ERROR):
        response = client.get("/users/diagnostics/fault/AdamYahya")
    assert response.status_code == 500
    body = response.get_json()
    assert set(body) == {"status", "message", "error_id"}
    text = response.get_data(as_text=True)
    for secret in ("Traceback", "RuntimeError", config.DB_PATH, config.SECRET_KEY):
        assert secret not in text
    # The operator log has the full traceback under the same error_id.
    assert body["error_id"] in caplog.text and "RuntimeError" in caplog.text


def test_database_unavailable_is_503_with_retry_after(client, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "missing-dir" / "users.db"))
    response = client.post("/users/login/AdamYahya",
                           json={"username": "admin", "password": "Whatever1"})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    body = response.get_json()
    assert body["message"].startswith("The user database is temporarily unavailable")
    assert "missing-dir" not in response.get_data(as_text=True)


def test_database_locked_is_503(client, monkeypatch, admin_headers):
    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(repository, "get_all", locked)
    assert client.get("/users/AdamYahya", headers=admin_headers).status_code == 503


def test_sql_bug_is_500_not_503(client, monkeypatch, admin_headers):
    """A programming error must not be reported as a temporary outage."""
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("no such column: nickname")
    monkeypatch.setattr(repository, "get_all", broken)
    response = client.get("/users/AdamYahya", headers=admin_headers)
    assert response.status_code == 500
    assert "nickname" not in response.get_data(as_text=True)


@pytest.mark.parametrize("message, unavailable", [
    ("unable to open database file", True),
    ("database is locked", True),
    ("attempt to write a readonly database", True),
    ("no such table: users", False),
    ('near "SELEC": syntax error', False),
])
def test_is_database_unavailable(message, unavailable):
    assert is_database_unavailable(sqlite3.OperationalError(message)) is unavailable


def test_retry_later_error_never_sends_zero_seconds():
    assert RetryLaterError("wait", 429, 0).retry_after == 1
    assert RetryLaterError("wait", 503, 12.7).retry_after == 12


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409])
def test_every_error_uses_the_same_json_shape(client, admin_headers, make_user, status):
    _, regular = make_user("regular1")
    requests = {
        400: lambda: client.post("/users/login/AdamYahya", json={"password": "x"}),
        401: lambda: client.get("/users/AdamYahya"),
        403: lambda: client.get("/users/AdamYahya", headers=regular),
        404: lambda: client.get("/users/ghost/AdamYahya", headers=admin_headers),
        409: lambda: client.post("/users/register/AdamYahya", json={
            "full_name": "A", "username": "regular1", "email": "x@example.com",
            "password": "Passw0rdOk", "department": "IT"}),
    }
    response = requests[status]()
    assert response.status_code == status
    assert response.is_json
    assert set(response.get_json()) == {"status", "message"}
    assert response.get_json()["status"] == "error"
