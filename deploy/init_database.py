"""Initialize one Compose volume using the repository's existing migrations."""

import fcntl
import os
from pathlib import Path
import sqlite3

from common.db import get_connection
from common.validators import validate_password
from database import init_db


def main():
    runtime_key = os.environ.get("SECRET_KEY", "")
    if len(runtime_key.encode("utf-8")) < 32:
        raise SystemExit("Set SECRET_KEY to a fresh value of at least 32 bytes.")

    password = os.environ.get("ADMIN_PASSWORD", "")
    if not password or password == "Admin@1234":
        raise SystemExit("Set ADMIN_PASSWORD to a new administrator password.")
    validate_password(password)

    volume = Path("/data")
    db = Path(os.environ["DB_PATH"]).resolve()
    if db.parent != volume or db.name == ".bootstrap.lock":
        raise SystemExit("EECE_DB_PATH must name a database file directly under /data.")
    if sqlite3.sqlite_version_info < (3, 35, 0):
        raise SystemExit("S8 requires SQLite 3.35 or later.")

    # The init job normally runs once. The volume lock also serializes
    # accidental concurrent manual invocations against the same data.
    os.umask(0o027)
    with (volume / ".bootstrap.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        init_db.main()
        with get_connection() as connection:
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        if journal_mode.lower() != "wal":
            raise SystemExit("The database did not enter SQLite WAL mode.")
    print(f"SQLite {sqlite3.sqlite_version}; journal_mode={journal_mode}; uid={os.getuid()}")


if __name__ == "__main__":
    main()
