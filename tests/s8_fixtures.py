"""Isolated identities and notification data for the S8 tests."""

from types import SimpleNamespace

import pytest

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from notification_service.app import app


@pytest.fixture
def s8_fixture(tmp_path, monkeypatch):
    database = str(tmp_path / "notifications.db")
    monkeypatch.setattr(config, "DB_PATH", database)
    init_schema()
    identities = {
        "admin": (1, config.ROLE_ADMIN),
        "second_admin": (2, config.ROLE_ADMIN),
        "recipient": (3, config.ROLE_USER),
        "analyst": (4, config.ROLE_ANALYST),
        "auditor": (5, config.ROLE_AUDITOR),
    }
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (user_id, full_name, username, email, password_hash, department, role) "
            "VALUES (?, ?, ?, ?, 'unused', 'Security', ?)",
            ((uid, name, name, f"{name}@example.test", role) for name, (uid, role) in identities.items()),
        )
    headers = {
        name: {"Authorization": "Bearer " + create_token({"user_id": uid, "role": role})}
        for name, (uid, role) in identities.items()
    }
    return SimpleNamespace(client=app.test_client(), headers=headers, database=database)


def payload(**changes):
    return {
        "user_id": 3, "title": "Sample alert", "message": "Review the sample alert.",
        "notification_type": "Security Alert", "severity_level": "High", **changes,
    }
