"""Small database helpers shared by the Service 2 tests."""
from common.db import execute, get_connection


def count_rows(table):
    with get_connection() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def audit_actions():
    with get_connection() as conn:
        return [row[0] for row in conn.execute("SELECT action FROM logs ORDER BY log_id")]


def add_incident(asset_id, title="Phishing"):
    return execute(
        "INSERT INTO incidents (title, description, category, severity_level, reporter_id, "
        "asset_id) VALUES (?, 'd', 'Phishing', 'High', 1, ?)", (title, asset_id))


def add_vulnerability(asset_id, cve="CVE-2026-0001"):
    return execute(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity_level, "
        "asset_id, discovery_source) VALUES ('v', 'd', ?, 7.5, 'High', ?, 'Scanner')",
        (cve, asset_id))
