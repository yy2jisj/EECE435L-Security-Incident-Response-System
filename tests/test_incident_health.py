"""Liveness and dependency readiness for Incident Management."""

from contextlib import contextmanager
import socket
import sqlite3
from threading import Event, Thread
import time
from unittest.mock import Mock

import pytest
import requests
from werkzeug.serving import make_server

from common import config
from common.db import get_connection, init_schema
from incident_service import health
from incident_service.app import PROBE_ROUTE, app
from user_service.app import app as users


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "incident data.db"))
    init_schema()
    return app.test_client()


@contextmanager
def running_users(monkeypatch):
    server = make_server("127.0.0.1", 0, users, threaded=True)
    monkeypatch.setenv("USERS_SERVICE_URL", f"http://127.0.0.1:{server.server_port}")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_liveness_depends_on_neither_database_nor_s1(client, monkeypatch):
    unavailable = Mock(side_effect=AssertionError("Liveness must not call dependencies"))
    monkeypatch.setattr(health, "sqlite_ready", unavailable)
    monkeypatch.setattr(health, "users_ready", unavailable)
    response = client.get(f"{PROBE_ROUTE}/live")
    assert response.status_code == 200
    assert response.get_json()["data"] == {"live": True}
    assert response.headers["Cache-Control"] == "no-store"


def test_real_s1_success_outage_and_recovery(client, monkeypatch):
    with running_users(monkeypatch):
        response = client.get(f"{PROBE_ROUTE}/ready")
        assert response.status_code == 200
        assert response.get_json()["data"] == {
            "ready": True, "dependencies": {"sqlite": "ready", "s1": "ready"},
        }
        with socket.socket() as reservation, monkeypatch.context() as outage:
            reservation.bind(("127.0.0.1", 0))
            outage.setenv("USERS_SERVICE_URL", f"http://127.0.0.1:{reservation.getsockname()[1]}")
            response = client.get(f"{PROBE_ROUTE}/ready")
            assert response.status_code == 503
            assert response.get_json()["data"] == {
                "ready": False, "dependencies": {"sqlite": "ready", "s1": "unavailable"},
            }
            assert response.headers["Cache-Control"] == "no-store"
            assert client.get(f"{PROBE_ROUTE}/live").status_code == 200
        assert client.get(f"{PROBE_ROUTE}/ready").status_code == 200
        with get_connection() as conn:
            assert conn.execute("SELECT count(*) FROM logs").fetchone()[0] == 0


def test_missing_or_incompatible_database_is_unready_without_creating_it(client, tmp_path, monkeypatch):
    monkeypatch.setattr(health, "users_ready", lambda: True)
    missing = tmp_path / "not-created.db"
    with monkeypatch.context() as outage:
        outage.setattr(config, "DB_PATH", str(missing))
        response = client.get(f"{PROBE_ROUTE}/ready")
        assert response.status_code == 503
        assert "not-created" not in response.get_data(as_text=True)
        assert response.get_json()["data"]["dependencies"] == {"sqlite": "unavailable", "s1": "ready"}
        assert not missing.exists()
        conn = sqlite3.connect(missing)
        conn.close()
        assert client.get(f"{PROBE_ROUTE}/ready").status_code == 503
    assert client.get(f"{PROBE_ROUTE}/ready").status_code == 200


def test_s1_timeout_is_bounded_and_redacted(client, monkeypatch):
    monkeypatch.setenv("USERS_SERVICE_URL", "http://127.0.0.1:5001/")
    deadline = Mock(side_effect=requests.Timeout("private timeout detail"))
    monkeypatch.setattr(health.requests, "options", deadline)
    response = client.get(f"{PROBE_ROUTE}/ready")
    assert response.status_code == 503
    assert response.get_json()["data"]["dependencies"]["s1"] == "unavailable"
    assert "private timeout" not in response.get_data(as_text=True)
    deadline.assert_called_once_with("http://127.0.0.1:5001/users/login/AdamYahya",
                                    timeout=(0.5, 0.75), allow_redirects=False, stream=True)


@pytest.mark.parametrize(("status", "allowed"), [(302, "POST"), (200, "GET, OPTIONS"), (200, "")])
def test_s1_requires_its_expected_http_route(client, monkeypatch, status, allowed):
    response = requests.Response()
    response.status_code = status
    response.headers["Allow"] = allowed
    response._content = b""
    response._content_consumed = True
    monkeypatch.setattr(health.requests, "options", lambda *args, **kwargs: response)
    result = client.get(f"{PROBE_ROUTE}/ready")
    assert result.status_code == 503
    assert result.get_json()["data"]["dependencies"]["s1"] == "unavailable"



def test_readiness_deadline_includes_slow_name_resolution(client, monkeypatch):
    started = Event()
    release = Event()

    def slow_request(*args, **kwargs):
        started.set()
        release.wait(timeout=4)
        raise requests.ConnectionError("Simulated DNS failure")

    options = Mock(side_effect=slow_request)
    monkeypatch.setattr(health, "S1_DEADLINE", 0.04)
    monkeypatch.setattr(health.requests, "options", options)
    try:
        begin = time.monotonic()
        response = client.get(f"{PROBE_ROUTE}/ready")
        elapsed = time.monotonic() - begin
        assert started.is_set()
        assert response.status_code == 503
        assert elapsed < 1
        assert client.get(f"{PROBE_ROUTE}/ready").status_code == 503
        assert client.get(f"{PROBE_ROUTE}/live").status_code == 200
        options.assert_called_once()
    finally:
        release.set()
        assert health._s1_inflight.result(timeout=2) is False
