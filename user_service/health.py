"""Health checks for Service 1.

Implemented by: Adam Yahya

``/users/health/live/AdamYahya`` answers 200 whenever the process is up.
``/users/health/ready/AdamYahya`` checks the database, schema, writability and
configuration, and answers 503 when a critical check fails. It names the
failing check and never returns exception text, paths or secrets.
"""
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone

from common import config

VERSION = "2.0.0"
REQUIRED_TABLES = ("users", "logs", "user_mfa", "mfa_recovery_codes",
                   "mfa_challenges", "rate_limit_hits")
PROBE_TIMEOUT_SECONDS = 1.0
DEV_SECRET_KEY = "dev-only-secret-change-me"
STARTED_AT = time.time()

logger = logging.getLogger(__name__)


def liveness():
    """Body of the liveness probe."""
    return {
        "status": "alive",
        "service": "users",
        "version": VERSION,
        "uptime_seconds": int(time.time() - STARTED_AT),
        "checked_at": _now(),
    }


def readiness():
    """Run every readiness check.

    :return: ``(body, http_status)``.
    """
    checks = {}
    conn = None
    started = time.perf_counter()
    try:
        conn = _open_existing(config.DB_PATH)
        conn.execute("SELECT 1").fetchone()
        checks["database"] = _up(latency_ms=round((time.perf_counter() - started) * 1000, 2))
    except sqlite3.Error as error:
        logger.warning("Readiness: database check failed: %s", error)
        checks["database"] = _down(_reason(error))

    if conn is None or checks["database"]["status"] == "down":
        checks["schema"] = _down("not checked, the database is unavailable")
        checks["writable"] = _down("not checked, the database is unavailable")
    else:
        checks["schema"] = _check_schema(conn)
        checks["writable"] = _check_writable(conn)
    if conn is not None:
        conn.close()
    checks["configuration"] = _check_configuration()

    critical = ("database", "schema", "writable")
    if any(checks[name]["status"] == "down" for name in critical):
        status, code = "not_ready", 503
    elif checks["configuration"]["status"] != "up":
        status, code = "degraded", 200
    else:
        status, code = "ready", 200
    return {
        "status": status,
        "service": "users",
        "version": VERSION,
        "checks": checks,
        "checked_at": _now(),
    }, code


def _open_existing(path):
    """Open the database read-write without creating it, so a missing file is not reported as ready."""
    uri = "file:" + path.replace("?", "%3f").replace("#", "%23") + "?mode=rw"
    return sqlite3.connect(uri, uri=True, timeout=PROBE_TIMEOUT_SECONDS)


def _check_schema(conn):
    try:
        present = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
    except sqlite3.Error as error:
        logger.warning("Readiness: schema check failed: %s", error)
        return _down(_reason(error))
    missing = [table for table in REQUIRED_TABLES if table not in present]
    if missing:
        return _down("missing tables: " + ", ".join(missing)
                     + " (run python -m database.init_db)")
    return _up(tables=len(REQUIRED_TABLES))


def _check_writable(conn):
    # SQLite silently opens a write-protected file read-only, so check the
    # file (and its folder, where the WAL and journal files are created) first.
    folder = os.path.dirname(os.path.abspath(config.DB_PATH))
    if not (os.access(config.DB_PATH, os.W_OK) and os.access(folder, os.W_OK)):
        return _down("database is read-only")
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("ROLLBACK")
        return _up()
    except sqlite3.Error as error:
        logger.warning("Readiness: write check failed: %s", error)
        return _down(_reason(error))


def _check_configuration():
    problems = []
    if config.SECRET_KEY == DEV_SECRET_KEY:
        problems.append("SECRET_KEY uses the built-in development value")
    if not os.environ.get("MFA_SEED_KEY"):
        problems.append("MFA_SEED_KEY is not set (derived from SECRET_KEY)")
    if problems:
        return {"status": "warning", "critical": False, "problems": problems}
    return _up(critical=False)


def _reason(error):
    """Turn a sqlite3 error into a short public reason (no paths or SQL)."""
    text = str(error).lower()
    if "locked" in text or "busy" in text:
        return "database is locked by another writer"
    if "readonly" in text or "read-only" in text:
        return "database is read-only"
    if "unable to open" in text:
        return "database file cannot be opened"
    if "disk" in text:
        return "disk error or disk full"
    return "database error"


def _up(**details):
    return {"status": "up", **details}


def _down(reason):
    return {"status": "down", "reason": reason}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
