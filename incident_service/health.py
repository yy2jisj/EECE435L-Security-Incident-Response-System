"""Read-only, bounded dependency probes for Incident Management."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from threading import Lock

import requests

from common import config

SQLITE_TIMEOUT = 0.25
S1_TIMEOUT = (0.5, 0.75)
S1_DEADLINE = 1.5
S1_LOGIN_PATH = "/users/login/AdamYahya"

_s1_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="s3-readiness")
_s1_lock = Lock()
_s1_inflight = None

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


def _probe_users():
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


def users_ready():
    # Socket timeouts do not cover DNS. Wait at most S1_DEADLINE for the
    # one in-flight request, even if the resolver takes longer to return.
    global _s1_inflight
    with _s1_lock:
        if _s1_inflight is None or _s1_inflight.done():
            _s1_inflight = _s1_executor.submit(_probe_users)
        probe = _s1_inflight
    try:
        return probe.result(timeout=S1_DEADLINE)
    except TimeoutError:
        return False
