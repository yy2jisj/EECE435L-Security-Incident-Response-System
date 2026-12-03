"""Repeatable workload for profiling Service 2 (Assets).

Implemented by: Adam Yahya

Runs the real Flask views through the test client against a separate profiling
database (``asset_service/target/profiling/profile.db``). The database is
rebuilt on every run with a fixed seed, so before and after runs send exactly
the same requests. Tokens are signed with the same code Service 1 uses, so no
other service has to be running.

Scenarios (Sprint I routes, unchanged by Sprint II):

* ``detail``  - 300 x ``GET /assets/<id>`` (asset + related incidents/vulnerabilities)
* ``search``  - 60 searches (type+criticality, exact IP, name text, department text)
* ``create``  - 100 valid ``POST /assets`` (201)
* ``update``  - 100 ``PUT /assets/<id>`` (200)
* ``reject``  - 100 invalid ``POST /assets`` (400, validation fails)
* ``list``    - 5 x ``GET /assets`` returning every asset

Set ``PROFILE_TARGET=baseline`` to run the same requests against the frozen
Sprint I code (``sprint1_baseline/``) so before and after are measured in the
same session on the same machine.
"""
import os
import random
import sys
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = SERVICE_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common import config  # noqa: E402
from common.auth import create_token  # noqa: E402
from common.db import get_connection, init_schema  # noqa: E402

N_ASSETS = int(os.environ.get("PROFILE_ASSETS", 5000))
N_INCIDENTS = int(os.environ.get("PROFILE_INCIDENTS", 5000))
N_VULNERABILITIES = int(os.environ.get("PROFILE_VULNERABILITIES", 5000))
N_OWNERS = 50
N_DETAILS = int(os.environ.get("PROFILE_DETAILS", 300))
N_SEARCHES = int(os.environ.get("PROFILE_SEARCHES", 60))
N_CREATES = int(os.environ.get("PROFILE_CREATES", 100))
N_UPDATES = int(os.environ.get("PROFILE_UPDATES", 100))
N_REJECTS = int(os.environ.get("PROFILE_REJECTS", 100))
N_LISTS = int(os.environ.get("PROFILE_LISTS", 5))
SEED = 435

TYPES = ("Server", "Workstation", "Database", "Application", "Network Device",
         "Cloud Resource")
LEVELS = ("Low", "Medium", "High", "Critical")
DEPARTMENTS = ("IT Security", "Finance", "Operations", "Engineering", "HR",
               "Legal", "Marketing", "Support")
PROFILE_DB = SERVICE_DIR / "target" / "profiling" / "profile.db"


def ip_for(index):
    """A unique, valid IPv4 address for asset number ``index``."""
    return f"10.{(index >> 16) & 255}.{(index >> 8) & 255}.{index & 255}"


def build_database(path=PROFILE_DB, assets=N_ASSETS):
    """Create the profiling database: schema, admin, owners, assets and links.

    :param path: database file (deleted and recreated).
    :param assets: number of synthetic assets.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    config.DB_PATH = str(path)
    init_schema()
    from database.init_db import create_default_admin
    create_default_admin()
    rng = random.Random(SEED)
    owners = [(f"Owner {i}", f"owner{i:03d}", f"owner{i:03d}@example.test", "x",
               DEPARTMENTS[i % len(DEPARTMENTS)], config.ROLE_USER)
              for i in range(1, N_OWNERS + 1)]
    rows = [(f"Asset {i:05d} {TYPES[i % 6]}", TYPES[i % 6], ip_for(i),
             "Ubuntu 24.04" if i % 2 else None, DEPARTMENTS[i % 8],
             2 + (i % N_OWNERS), f"Rack {i % 40}", LEVELS[(i // 3) % 4],
             "Active" if i % 7 else "Inactive") for i in range(1, assets + 1)]
    incidents = [(f"Incident {i}", "Synthetic incident", "Malware", LEVELS[i % 4], 1,
                  rng.randint(1, assets)) for i in range(1, N_INCIDENTS + 1)]
    vulnerabilities = [(f"Vulnerability {i}", "Synthetic vulnerability",
                        f"CVE-2026-{i:05d}", 5.0, LEVELS[i % 4], rng.randint(1, assets),
                        "Scanner") for i in range(1, N_VULNERABILITIES + 1)]
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (full_name, username, email, password_hash, department, role) "
            "VALUES (?, ?, ?, ?, ?, ?)", owners)
        conn.executemany(
            "INSERT INTO assets (asset_name, asset_type, ip_address, operating_system, "
            "department, owner_id, location, criticality_level, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity_level, "
            "reporter_id, asset_id) VALUES (?, ?, ?, ?, ?, ?)", incidents)
        conn.executemany(
            "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, "
            "severity_level, asset_id, discovery_source) VALUES (?, ?, ?, ?, ?, ?, ?)",
            vulnerabilities)
    return path


class Workload:
    """The fixed request mix. Every method asserts the expected status code."""

    SCENARIOS = ("detail", "search", "create", "update", "reject", "list")

    def __init__(self, client, assets=N_ASSETS):
        self.client = client
        self.assets = assets
        self.admin = {"Authorization": "Bearer " + create_token(
            {"user_id": 1, "role": config.ROLE_ADMIN})}

    def _ids(self, count, salt):
        rng = random.Random(SEED + salt)
        return [rng.randint(1, self.assets) for _ in range(count)]

    def detail(self, count=N_DETAILS):
        for asset_id in self._ids(count, 1):
            response = self.client.get(f"/assets/{asset_id}/AdamYahya", headers=self.admin)
            assert response.status_code == 200, response.status_code

    def search(self, count=N_SEARCHES):
        rng = random.Random(SEED + 2)
        for index in range(count):
            kind = index % 4
            if kind == 0:
                query = {"asset_type": rng.choice(TYPES),
                         "criticality_level": rng.choice(LEVELS)}
            elif kind == 1:
                query = {"ip_address": ip_for(rng.randint(1, self.assets))}
            elif kind == 2:
                query = {"asset_name": f"Asset {rng.randint(1, self.assets // 10):04d}"}
            else:
                query = {"department": rng.choice(DEPARTMENTS)[:5]}
            response = self.client.get("/assets/search/AdamYahya", query_string=query,
                                       headers=self.admin)
            assert response.status_code == 200, response.status_code

    def create(self, count=N_CREATES):
        rng = random.Random(SEED + 3)
        for index in range(count):
            response = self.client.post("/assets/AdamYahya", headers=self.admin, json={
                "asset_name": f"Profiling asset {index}",
                "asset_type": rng.choice(TYPES),
                "ip_address": f"192.168.{index // 250}.{index % 250 + 1}",
                "department": rng.choice(DEPARTMENTS),
                "owner_id": rng.randint(2, N_OWNERS + 1),
                "criticality_level": rng.choice(LEVELS),
            })
            assert response.status_code == 201, response.get_json()

    def update(self, count=N_UPDATES):
        rng = random.Random(SEED + 4)
        for asset_id in self._ids(count, 5):
            response = self.client.put(
                f"/assets/{asset_id}/AdamYahya", headers=self.admin,
                json={"criticality_level": rng.choice(LEVELS),
                      "status": rng.choice(("Active", "Under Maintenance"))})
            assert response.status_code == 200, response.get_json()

    def reject(self, count=N_REJECTS):
        for index in range(count):
            response = self.client.post("/assets/AdamYahya", headers=self.admin, json={
                "asset_name": f"Rejected asset {index}", "asset_type": "Server",
                "ip_address": "999.1.1.1", "department": "Finance",
                "owner_id": 2, "criticality_level": "High"})
            assert response.status_code == 400, response.status_code

    def list(self, count=N_LISTS):
        for _ in range(count):
            response = self.client.get("/assets/AdamYahya", headers=self.admin)
            assert response.status_code == 200, response.status_code
            assert len(response.get_json()["data"]) >= self.assets

    def run_all(self):
        for scenario in self.SCENARIOS:
            getattr(self, scenario)()


def target_modules():
    """``(app module, repository module)`` of the code being profiled.

    ``PROFILE_TARGET=baseline`` selects the frozen Sprint I code in
    ``sprint1_baseline/``; the default is the current service.
    """
    if os.environ.get("PROFILE_TARGET", "current") == "baseline":
        from asset_service.profiling.sprint1_baseline import app, repository
    else:
        from asset_service import app, repository
    return app, repository


def new_client():
    """A Flask test client for Service 2 pointed at the profiling database."""
    app = target_modules()[0].app
    app.config["TESTING"] = True
    return app.test_client()
