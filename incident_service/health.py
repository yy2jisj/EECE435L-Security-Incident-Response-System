"""Read-only, bounded dependency probes for Incident Management."""

from contextlib import closing
from pathlib import Path
import sqlite3

import requests

from common import config

SQLITE_TIMEOUT = 0.25
S1_TIMEOUT = (0.5, 0.75)
S1_LOGIN_PATH = "/users/login/AdamYahya"

# Compile a query against the tables and columns used by incident operations.
# No transaction or row scan is needed to verify that the schema is usable.
SCHEMA_PROBE = """
    SELECT incidents.incident_id, investigation_notes.note_id, users.user_id,
           assets.asset_id, notifications.notification_type, notifications.severity_level,
           notifications.incident_id, logs.log_id
    FROM incidents, investigation_notes, users, assets, notifications, logs
    LIMIT 0
"""


def sqlite_ready():
    try:
        target = Path(config.DB_PATH).resolve().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(target, uri=True, timeout=SQLITE_TIMEOUT)) as conn:
            conn.execute(SCHEMA_PROBE)
    except (OSError, sqlite3.Error, ValueError):
        return False
    return True


def users_ready():
    # Flask's automatic OPTIONS response checks the S1 route without
    # supplying credentials, opening a database connection or writing an audit event.
    try:
        with requests.options(
            config.service_url("users").rstrip("/") + S1_LOGIN_PATH,
            timeout=S1_TIMEOUT,
            allow_redirects=False,
            stream=True,
        ) as response:
            allowed = {method.strip().upper() for method in response.headers.get("Allow", "").split(",")}
            return response.status_code == 200 and "POST" in allowed
    except requests.RequestException:
        return False
