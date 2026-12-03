"""Shared pytest fixtures for Service 1.

Every test gets its own SQLite file under pytest's ``tmp_path``. The real
database in ``database/security_incident.db`` is never opened, so the tests
cannot change demonstration data.
"""
import base64
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common import config  # noqa: E402
from common.db import get_connection, init_schema  # noqa: E402
from database.init_db import ADMIN_PASSWORD, create_default_admin  # noqa: E402
from user_service import mfa  # noqa: E402
from user_service.app import app as service1_app  # noqa: E402

PASSWORD = "Fixture435Pass"


class FakeClock:
    """Controllable replacement for ``mfa.clock`` (Unix seconds)."""

    def __init__(self, start):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def test_database(tmp_path, monkeypatch):
    """Point Service 1 at a fresh temporary database for every test."""
    db_file = tmp_path / "service1_test.db"
    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    monkeypatch.setenv("MFA_SEED_KEY", "pytest-only-mfa-seed-key")
    monkeypatch.delenv("SERVICE1_FAULT_INJECTION", raising=False)
    init_schema()
    create_default_admin()
    return db_file


@pytest.fixture
def clock(monkeypatch):
    """Freeze MFA time at the start of a 30-second step; tests move it."""
    fake = FakeClock(1_800_000_000)          # 2027-01-15, a step boundary
    monkeypatch.setattr(mfa, "clock", fake)
    return fake


@pytest.fixture
def client():
    service1_app.config["TESTING"] = True
    return service1_app.test_client()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def login(client, username, password):
    response = client.post("/users/login/AdamYahya",
                           json={"username": username, "password": password})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["data"]


@pytest.fixture
def admin_headers(client):
    """Bearer header of the seeded administrator (password only, no MFA)."""
    return bearer(login(client, "admin", ADMIN_PASSWORD)["token"])


@pytest.fixture
def make_user(client, admin_headers):
    """Factory: create an account with a role and return its id and header."""

    def create(username, role=config.ROLE_USER, status="Active"):
        body = {"full_name": "Test Person", "username": username,
                "email": f"{username}@example.test", "password": PASSWORD,
                "department": "Security", "role": role}
        response = client.post("/users/register/AdamYahya", headers=admin_headers, json=body)
        assert response.status_code == 201, response.get_json()
        user_id = response.get_json()["data"]["user_id"]
        if status != "Active":
            set_status(user_id, status)
            return user_id, None
        return user_id, bearer(login(client, username, PASSWORD)["token"])

    return create


def set_status(user_id, status):
    with get_connection() as conn:
        conn.execute("UPDATE users SET account_status = ? WHERE user_id = ?",
                     (status, user_id))


def seed_from_secret(secret):
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def enroll(client, headers, password, clock):
    """Run setup and activation; return (seed, recovery_codes)."""
    setup = client.post("/users/mfa/setup/AdamYahya", headers=headers,
                        json={"password": password})
    assert setup.status_code == 201, setup.get_json()
    seed = seed_from_secret(setup.get_json()["data"]["secret"])
    activate = client.post("/users/mfa/activate/AdamYahya", headers=headers,
                           json={"code": mfa.totp(seed, clock.now)})
    assert activate.status_code == 200, activate.get_json()
    clock.advance(mfa.PERIOD_SECONDS)        # the activation code is now used
    return seed, activate.get_json()["data"]["recovery_codes"]


@pytest.fixture
def mfa_admin(client, admin_headers, clock):
    """The seeded admin with MFA enabled. Returns its seed and recovery codes."""
    seed, codes = enroll(client, admin_headers, ADMIN_PASSWORD, clock)
    return {"seed": seed, "recovery_codes": codes}


def start_mfa_login(client, username="admin", password=ADMIN_PASSWORD):
    data = login(client, username, password)
    assert data["mfa_required"] is True
    return data["mfa_token"]


@pytest.fixture
def mfa_admin_headers(client, mfa_admin, clock):
    """Bearer header of the admin after a full password + TOTP login."""
    challenge = start_mfa_login(client)
    response = client.post("/users/login/mfa/AdamYahya", json={
        "mfa_token": challenge, "code": mfa.totp(mfa_admin["seed"], clock.now)})
    assert response.status_code == 200, response.get_json()
    clock.advance(mfa.PERIOD_SECONDS)
    return bearer(response.get_json()["data"]["token"])
