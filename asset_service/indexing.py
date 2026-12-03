"""Database indexes for Service 2 (Sprint II enhancement: database indexing).

Implemented by: Adam Yahya

The indexes live here (and not in ``database/schema.sql``) so they can be
created, measured and dropped on their own. ``apply_indexes`` is safe to repeat.
Run ``python -m asset_service.indexing`` to create them, or
``python -m asset_service.indexing --drop`` to remove them again.
"""
import argparse
import sqlite3

from common import config

# name -> (table, columns, which query it serves)
#
# Rejected after measuring: criticality_level alone, status,
# and (asset_type, criticality_level). Each value or pair matches 8-25 % of the
# rows, so SQLite used the index but the query was not faster (0.8x-1.1x, the
# composite was even slower because every match costs a random table lookup)
# while every write would have to maintain it. Those queries stay table scans.
INDEXES = {
    "idx_assets_ip_address": ("assets", "ip_address",
                              "search by exact IP address"),
    "idx_incidents_asset": ("incidents", "asset_id",
                            "related incidents of one asset (GET asset); foreign key"),
    "idx_vulnerabilities_asset": ("vulnerabilities", "asset_id",
                                  "related vulnerabilities of one asset; foreign key"),
}


def apply_indexes(path=None):
    """Create every index that is missing, then refresh the planner statistics.

    :param path: database file; defaults to the configured database.
    :return: names of the indexes that now exist.
    """
    conn = sqlite3.connect(path or config.DB_PATH, timeout=10)
    try:
        for name, (table, columns, _purpose) in INDEXES.items():
            conn.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({columns})")
        conn.execute("ANALYZE")
        conn.commit()
        return existing_indexes(conn)
    finally:
        conn.close()


def drop_indexes(path=None):
    """Remove the indexes created by :func:`apply_indexes`."""
    conn = sqlite3.connect(path or config.DB_PATH, timeout=10)
    try:
        for name in INDEXES:
            conn.execute(f"DROP INDEX IF EXISTS {name}")
        conn.commit()
    finally:
        conn.close()


def existing_indexes(conn):
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
    return sorted(row[0] for row in rows if row[0] in INDEXES)


def main():
    parser = argparse.ArgumentParser(description="Create or drop the Service 2 indexes")
    parser.add_argument("--drop", action="store_true", help="drop the indexes instead")
    args = parser.parse_args()
    if args.drop:
        drop_indexes()
        print("Service 2 indexes dropped")
    else:
        for name in apply_indexes():
            table, columns, purpose = INDEXES[name]
            print(f"{name:<30} {table}({columns})  -- {purpose}")


if __name__ == "__main__":
    main()
