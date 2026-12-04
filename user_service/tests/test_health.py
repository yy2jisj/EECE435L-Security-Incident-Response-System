"""Health and readiness checks (Sprint II enhancement 3).

Implemented by: Adam Yahya
"""
import os
import sqlite3

import pytest

from common import config
from user_service import health

LIVE = "/users/health/live/AdamYahya"
READY = "/users/health/ready/AdamYahya"


@pytest.fixture
def good_config(monkeypatch):
    monkeypatch.setattr(config, "SECRET_KEY", "pytest-secret-that-is-not-the-default")
    monkeypatch.setenv("MFA_SEED_KEY", "pytest-only-mfa-seed-key")


def test_liveness_is_public_and_not_cached(client):
    response = client.get(LIVE)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    body = response.get_json()
    assert body["status"] == "alive"
    assert body["version"] == health.VERSION
    assert body["uptime_seconds"] >= 0


def test_ready_when_every_dependency_works(client, good_config):
    response = client.get(READY)
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ready"
    assert {name: check["status"] for name, check in body["checks"].items()} == {
        "database": "up", "schema": "up", "writable": "up", "configuration": "up"}
    assert body["checks"]["database"]["latency_ms"] >= 0
    assert body["checks"]["schema"]["tables"] == len(health.REQUIRED_TABLES)


def test_missing_database_is_not_ready_and_is_not_created(client, monkeypatch, tmp_path):
    missing = tmp_path / "nowhere.db"
    monkeypatch.setattr(config, "DB_PATH", str(missing))
    response = client.get(READY)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    body = response.get_json()
    assert body["status"] == "not_ready"
    assert body["checks"]["database"] == {"status": "down",
                                          "reason": "database file cannot be opened"}
    assert body["checks"]["schema"]["status"] == "down"
    assert not missing.exists()                    # the probe never creates the file


def test_liveness_stays_up_while_the_database_is_down(client, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "missing" / "users.db"))
    assert client.get(LIVE).status_code == 200
    assert client.get(READY).status_code == 503


def test_missing_table_is_not_ready(client, test_database):
    with sqlite3.connect(test_database) as conn:
        conn.execute("DROP TABLE rate_limit_hits")
    response = client.get(READY)
    assert response.status_code == 503
    schema = response.get_json()["checks"]["schema"]
    assert schema["status"] == "down"
    assert "rate_limit_hits" in schema["reason"]
    assert "database.init_db" in schema["reason"]


def test_locked_database_is_not_ready(client, test_database, monkeypatch):
    monkeypatch.setattr(health, "PROBE_TIMEOUT_SECONDS", 0.05)
    holder = sqlite3.connect(test_database)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        response = client.get(READY)
    finally:
        holder.rollback()
        holder.close()
    assert response.status_code == 503
    assert response.get_json()["status"] == "not_ready"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
def test_read_only_database_is_not_ready(client, test_database, tmp_path, monkeypatch):
    os.chmod(test_database, 0o444)
    try:
        response = client.get(READY)
    finally:
        os.chmod(test_database, 0o644)
    assert response.status_code == 503
    assert response.get_json()["checks"]["writable"] == {
        "status": "down", "reason": "database is read-only"}


def test_development_secrets_make_the_service_degraded_not_down(client, monkeypatch):
    monkeypatch.setattr(config, "SECRET_KEY", health.DEV_SECRET_KEY)
    monkeypatch.delenv("MFA_SEED_KEY")
    response = client.get(READY)
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "degraded"
    problems = body["checks"]["configuration"]["problems"]
    assert len(problems) == 2
    assert health.DEV_SECRET_KEY not in str(body)                # names, never values


def test_probe_never_leaks_paths_or_errors(client, monkeypatch, tmp_path):
    secret_path = tmp_path / "very-secret-folder" / "users.db"
    monkeypatch.setattr(config, "DB_PATH", str(secret_path))
    text = client.get(READY).get_data(as_text=True)
    assert "very-secret-folder" not in text
    assert "OperationalError" not in text


@pytest.mark.parametrize("message, reason", [
    ("database is locked", "database is locked by another writer"),
    ("attempt to write a readonly database", "database is read-only"),
    ("unable to open database file", "database file cannot be opened"),
    ("disk I/O error", "disk error or disk full"),
    ("no such column: x", "database error"),
])
def test_reason_mapping(message, reason):
    assert health._reason(sqlite3.OperationalError(message)) == reason


def test_health_endpoints_are_not_rate_limited(client, monkeypatch):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LIST_USERS", "1/60")
    for _ in range(5):
        response = client.get(READY)
        assert response.status_code == 200
        assert "X-RateLimit-Limit" not in response.headers
