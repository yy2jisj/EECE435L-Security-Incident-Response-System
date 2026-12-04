import pytest

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema


@pytest.fixture
def identities(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "services.db"))
    init_schema()
    headers = {}
    with get_connection() as conn:
        for role in config.ALL_ROLES:
            row = conn.execute(
                "INSERT INTO users(full_name,username,email,password_hash,department,role) "
                "VALUES (?,?,?,'unused','QA',?)", (role, role, role + "@example.test", role))
            token = create_token({"user_id": row.lastrowid, "role": role})
            headers[role] = {"Authorization": "Bearer " + token}
    return headers
