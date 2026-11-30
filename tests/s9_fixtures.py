"""Fast, isolated S9 fixtures with real shared token and role validation."""

from types import SimpleNamespace

import pytest

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from playbook_service.app import BASE_ROUTE, app


def playbook_body(name="Incident response", category="Malware", severity="High"):
    return {"playbook_name": name, "description": "Confirm scope and document the response.",
            "incident_category": category, "severity_level": severity}


@pytest.fixture
def s9(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "playbooks.db"))
    init_schema()
    roles = (config.ROLE_ADMIN, config.ROLE_ANALYST, config.ROLE_USER, config.ROLE_AUDITOR,
             config.ROLE_ANALYST)
    keys = ("admin", "analyst", "employee", "auditor", "other_analyst")
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (full_name, username, email, password_hash, department, role) "
            "VALUES (?, ?, ?, 'unused', 'Security', ?)",
            ((key, key, f"{key}@example.test", role) for key, role in zip(keys, roles)),
        )
        conn.execute(
            "INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, criticality_level) "
            "VALUES ('Fixture server', 'Server', '192.0.2.3', 'Security', 3, 'High')"
        )
    client = app.test_client()
    headers = {key: {"Authorization": "Bearer " + create_token({"user_id": i, "role": role})}
               for i, (key, role) in enumerate(zip(keys, roles), 1)}

    def create_playbook(**kwargs):
        response = client.post(BASE_ROUTE, headers=headers["admin"], json=playbook_body(**kwargs))
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]["playbook_id"]

    return SimpleNamespace(client=client, headers=headers, create_playbook=create_playbook)
