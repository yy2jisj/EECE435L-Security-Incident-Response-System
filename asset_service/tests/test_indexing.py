"""Database indexing enhancement: the indexes exist and the planner uses them."""
import sqlite3

import pytest

from asset_service import indexing
from common import config
from common.db import get_connection

pytestmark = pytest.mark.indexing


def plan(sql, params=()):
    with get_connection() as conn:
        return " | ".join(row["detail"] for row in
                          conn.execute("EXPLAIN QUERY PLAN " + sql, params))


@pytest.fixture
def populated():
    """200 assets, 200 incidents and 200 vulnerabilities so the planner has data."""
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, "
            "criticality_level) VALUES (?, ?, ?, 'IT', 1, ?)",
            [(f"A{i}", ("Server", "Database")[i % 2], f"10.0.{i // 250}.{i % 250}",
              ("Low", "High", "Critical")[i % 3]) for i in range(1, 201)])
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity_level, "
            "reporter_id, asset_id) VALUES ('t', 'd', 'c', 'High', 1, ?)",
            [(i,) for i in range(1, 201)])
        conn.executemany(
            "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, "
            "severity_level, asset_id, discovery_source) VALUES ('t', 'd', ?, 5, 'High', ?, 's')",
            [(f"CVE-2026-{i:04d}", i) for i in range(1, 201)])


def test_apply_creates_every_index_and_is_repeatable(populated):
    first = indexing.apply_indexes()
    second = indexing.apply_indexes()
    assert first == second == sorted(indexing.INDEXES)


def test_drop_removes_them(populated):
    indexing.apply_indexes()
    indexing.drop_indexes()
    with get_connection() as conn:
        assert indexing.existing_indexes(conn) == []


QUERIES = {
    "idx_assets_ip_address": ("SELECT asset_id FROM assets WHERE ip_address = ?", ("10.0.0.7",)),
    "idx_incidents_asset": ("SELECT incident_id FROM incidents WHERE asset_id = ?", (5,)),
    "idx_vulnerabilities_asset": (
        "SELECT vulnerability_id, title FROM vulnerabilities WHERE asset_id = ?", (5,)),
}


@pytest.mark.parametrize("name", ["idx_assets_ip_address", "idx_incidents_asset",
                                  "idx_vulnerabilities_asset"])
def test_query_scans_before_and_searches_after(populated, name):
    sql, params = QUERIES[name]
    assert "SCAN" in plan(sql, params) and name not in plan(sql, params)
    indexing.apply_indexes()
    after = plan(sql, params)
    assert name in after and "SCAN" not in after


def test_queries_return_the_same_rows_with_and_without_indexes(populated):
    def rows():
        return [get_connection_rows(sql, params) for sql, params in QUERIES.values()]
    before = rows()
    indexing.apply_indexes()
    assert rows() == before


def get_connection_rows(sql, params):
    with get_connection() as conn:
        return sorted(tuple(r) for r in conn.execute(sql, params).fetchall())


def test_a_unique_foreign_key_still_protects_an_indexed_table(populated):
    indexing.apply_indexes()
    with pytest.raises(sqlite3.IntegrityError):
        with get_connection() as conn:
            conn.execute("DELETE FROM assets WHERE asset_id = 5")   # still has an incident


def test_api_results_do_not_change_with_indexes(client, admin_headers, populated):
    url = "/assets/search/AdamYahya?asset_type=server&criticality_level=high"
    before = client.get(url, headers=admin_headers).get_json()
    indexing.apply_indexes()
    assert client.get(url, headers=admin_headers).get_json() == before


def test_apply_indexes_works_on_an_explicit_path(tmp_path, monkeypatch):
    other = tmp_path / "other.db"
    monkeypatch.setattr(config, "DB_PATH", str(other))
    from common.db import init_schema
    init_schema()
    assert indexing.apply_indexes(str(other)) == sorted(indexing.INDEXES)
