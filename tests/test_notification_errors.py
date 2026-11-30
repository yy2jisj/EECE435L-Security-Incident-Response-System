"""Verify S8 error contracts, recipient privacy and input boundaries."""

import sqlite3

import pytest

from common import config
from common.db import fetch_one
from common.errors import ValidationError
from notification_service import repository
from notification_service.app import BASE_ROUTE
from notification_service.models import MAX_ID, Notification, notification_id
from s8_fixtures import payload, s8_fixture


@pytest.mark.parametrize("value", [True, 0, -1, str(MAX_ID + 1), "9" * 20])
def test_invalid_notification_ids_raise(value):
    with pytest.raises(ValidationError):
        notification_id(value)


def test_notification_maximum_lengths_and_id():
    item = Notification(**payload(user_id=MAX_ID, title="T" * 255, message="M" * 4000))
    assert (len(item.title), len(item.message), item.user_id) == (255, 4000, MAX_ID)
    with pytest.raises(ValidationError):
        Notification(**payload(title="T" * 256))
    with pytest.raises(ValidationError):
        Notification(**payload(message="M" * 4001))


def test_request_errors_and_resource_privacy(s8_fixture):
    client = s8_fixture.client
    headers = s8_fixture.headers
    assert client.post(BASE_ROUTE, json={"title": "Only a title"}, headers=headers["admin"]).status_code == 400
    assert client.post(BASE_ROUTE, data="{", content_type="application/json",
                       headers=headers["admin"]).status_code == 400
    assert client.get(f"{BASE_ROUTE}/user/3").status_code == 401
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["recipient"]).status_code == 403
    assert client.get(f"{BASE_ROUTE}/{MAX_ID}", headers=headers["admin"]).status_code == 404
    assert client.get(f"{BASE_ROUTE}/{MAX_ID}", headers=headers["recipient"]).status_code == 403
    assert client.get(f"{BASE_ROUTE}/search?severity_level=High&severity_level=Low",
                      headers=headers["admin"]).status_code == 400


@pytest.mark.parametrize("error", [RuntimeError, sqlite3.OperationalError])
def test_unexpected_failure_logs_details_without_returning_them(s8_fixture, monkeypatch, caplog, error):
    def fail(user_id):
        raise error("private repository fault")

    monkeypatch.setattr(repository, "get_for_user", fail)
    response = s8_fixture.client.get(f"{BASE_ROUTE}/user/3", headers=s8_fixture.headers["admin"])
    assert response.status_code == 500
    assert response.get_json() == {"status": "error", "message": "Internal server error"}
    assert "private repository fault" in caplog.text


def test_real_database_open_failure_returns_503_then_recovers(s8_fixture, tmp_path, monkeypatch):
    client = s8_fixture.client
    headers = s8_fixture.headers["admin"]
    absent = tmp_path / "missing-directory" / "private.db"
    with monkeypatch.context() as outage:
        outage.setattr(config, "DB_PATH", str(absent))
        response = client.post(BASE_ROUTE, json=payload(), headers=headers)
        assert response.status_code == 503
        assert response.get_json() == {"status": "error", "message": "Notification data store is unavailable"}
        assert not absent.exists()
    assert fetch_one("SELECT count(*) AS total FROM notifications")["total"] == 0
    assert client.get(f"{BASE_ROUTE}/user/3", headers=headers).status_code == 200
