"""Shared pytest fixtures for Service 2 (Assets).

Every test gets its own SQLite file under pytest's ``tmp_path``. The real database in
``database/security_incident.db`` is never opened, so the tests cannot change demonstration
data.
"""
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from asset_service.app import app as service2_app  # noqa: E402
from common import config  # noqa: E402
from common.auth import create_token  # noqa: E402
from common.db import execute, init_schema  # noqa: E402
from database.init_db import create_default_admin  # noqa: E402

VALID_ASSET = {
    "asset_name": "Web Server 01",
    "asset_type": "Server",
    "ip_address": "10.0.0.5",
    "department": "IT Security",
    "owner_id": 1,
    "criticality_level": "High",
}


@pytest.fixture(autouse=True)
def test_database(tmp_path, monkeypatch):
    """Point Service 2 at a fresh temporary database."""
    db_file = tmp_path / "service2_test.db"
    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    monkeypatch.delenv("SERVICE2_FAULT_INJECTION", raising=False)
    init_schema()
    create_default_admin()
    return db_file


@pytest.fixture
def client():
    service2_app.config["TESTING"] = True
    return service2_app.test_client()


def make_user(role, username):
    """Insert a user directly and return its user_id."""
    return execute(
        "INSERT INTO users (full_name, username, email, password_hash, department, role) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (f"Test {username}", username, f"{username}@example.test", "x", "IT Security", role))


def headers_for(user_id, role):
    return {"Authorization": "Bearer " + create_token({"user_id": user_id, "role": role})}


def headers_of(role, username):
    return headers_for(make_user(role, username), role)


@pytest.fixture
def admin_headers():
    """Bearer header of the seeded administrator (user_id 1)."""
    return headers_for(1, config.ROLE_ADMIN)


@pytest.fixture
def analyst_headers():
    return headers_of(config.ROLE_ANALYST, "analyst")


@pytest.fixture
def auditor_headers():
    return headers_of(config.ROLE_AUDITOR, "auditor")


@pytest.fixture
def user_headers():
    return headers_of(config.ROLE_USER, "regular")


@pytest.fixture
def asset_payload():
    return dict(VALID_ASSET)


@pytest.fixture
def make_asset(client, admin_headers):
    """Factory: create an asset through the API and return its data."""
    counter = {"n": 0}

    def create(**overrides):
        counter["n"] += 1
        body = {**VALID_ASSET, "asset_name": f"Asset {counter['n']}",
                "ip_address": f"10.1.0.{counter['n']}", **overrides}
        response = client.post("/assets/AdamYahya", json=body, headers=admin_headers)
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]

    return create
