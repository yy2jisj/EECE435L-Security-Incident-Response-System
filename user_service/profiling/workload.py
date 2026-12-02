"""Repeatable workload for profiling Service 1.

Implemented by: Adam Yahya

Runs the Flask views through the test client against a separate profiling
database (``user_service/target/profiling/profile.db``). The database is rebuilt
on every run with a fixed seed, so before and after runs send the same requests.

Scenarios: ``lookup`` (300 username reads), ``login`` (20 logins), ``conflict``
(30 duplicate registrations, 409), and ``list`` (5 listings of all users).
"""
import os
import random
import sys
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = SERVICE_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from werkzeug.security import generate_password_hash  # noqa: E402

from common import config  # noqa: E402
from common.db import get_connection, init_schema  # noqa: E402

N_USERS = int(os.environ.get("PROFILE_USERS", 20000))
N_LOOKUPS = int(os.environ.get("PROFILE_LOOKUPS", 300))
N_LOGINS = int(os.environ.get("PROFILE_LOGINS", 20))
N_CONFLICTS = int(os.environ.get("PROFILE_CONFLICTS", 30))
N_LISTS = int(os.environ.get("PROFILE_LISTS", 5))
SEED = 435
# The workload sends 20 logins and 30 registrations from one address on
# purpose; the rate limiter (added after the before/after measurements) is
# switched off so every run measures the same code path.
os.environ.setdefault("SERVICE1_RATE_LIMIT_ENABLED", "0")
PASSWORD = "Profile435Pass"
DEPARTMENTS = ("IT Security", "Finance", "Operations", "Engineering", "HR")
ROLES = (config.ROLE_USER, config.ROLE_ANALYST, config.ROLE_AUDITOR, config.ROLE_USER)
PROFILE_DB = SERVICE_DIR / "target" / "profiling" / "profile.db"


def build_database(path=PROFILE_DB, users=N_USERS):
    """Create the profiling database: schema, default admin and synthetic users.

    The synthetic users share one password hash so the database can be built
    in seconds (hashing 20 000 passwords would take several minutes).
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    config.DB_PATH = str(path)
    init_schema()
    from database.init_db import create_default_admin
    create_default_admin()
    shared_hash = generate_password_hash(PASSWORD)
    rows = [(f"Synthetic User {i}", f"user{i:05d}", f"user{i:05d}@example.test",
             shared_hash, DEPARTMENTS[i % len(DEPARTMENTS)], ROLES[i % len(ROLES)])
            for i in range(1, users + 1)]
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (full_name, username, email, password_hash, department, role) "
            "VALUES (?, ?, ?, ?, ?, ?)", rows)
    return path


class Workload:
    """The fixed request mix. Every method asserts the expected status code."""

    def __init__(self, client, users=N_USERS):
        from database.init_db import ADMIN_PASSWORD
        self.client = client
        self.users = users
        response = client.post("/users/login/AdamYahya",
                               json={"username": "admin", "password": ADMIN_PASSWORD})
        assert response.status_code == 200, response.get_json()
        self.admin = {"Authorization": "Bearer " + response.get_json()["data"]["token"]}

    def _names(self, count, salt):
        rng = random.Random(SEED + salt)
        names = []
        for index in range(count):
            name = f"user{rng.randint(1, self.users):05d}"
            names.append(name.upper() if index % 2 else name)   # usernames ignore case
        return names

    def lookup(self, count=N_LOOKUPS):
        for name in self._names(count, 1):
            response = self.client.get(f"/users/{name}/AdamYahya", headers=self.admin)
            assert response.status_code == 200, response.status_code

    def login(self, count=N_LOGINS):
        for name in self._names(count, 2):
            response = self.client.post("/users/login/AdamYahya",
                                        json={"username": name, "password": PASSWORD})
            assert response.status_code == 200, response.status_code

    def conflict(self, count=N_CONFLICTS):
        for index, name in enumerate(self._names(count, 3)):
            response = self.client.post("/users/register/AdamYahya", json={
                "full_name": "Duplicate Person", "username": name,
                "email": f"duplicate{index}@example.test", "password": "Duplicate435Pass",
                "department": "Finance"})
            assert response.status_code == 409, response.status_code

    def list(self, count=N_LISTS):
        for _ in range(count):
            response = self.client.get("/users/AdamYahya", headers=self.admin)
            assert response.status_code == 200, response.status_code
            assert len(response.get_json()["data"]) == self.users + 1

    SCENARIOS = ("lookup", "login", "conflict", "list")

    def run_all(self):
        for scenario in self.SCENARIOS:
            getattr(self, scenario)()


def new_client():
    """A Flask test client for Service 1 pointed at the profiling database."""
    from user_service.app import app
    app.config["TESTING"] = True
    return app.test_client()
