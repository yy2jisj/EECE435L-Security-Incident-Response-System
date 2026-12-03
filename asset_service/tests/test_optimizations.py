"""Regression tests that keep the three Sprint II optimizations in place."""
import pytest

from common import db

pytestmark = pytest.mark.optimizations


@pytest.fixture
def connection_counter(monkeypatch):
    """Count how many SQLite connections the code opens."""
    opened = []
    real = db.sqlite3.connect

    def counting(*args, **kwargs):
        opened.append(args[0] if args else None)
        return real(*args, **kwargs)

    monkeypatch.setattr(db.sqlite3, "connect", counting)
    return opened


def test_detail_reads_use_one_connection_for_all_three_queries(client, admin_headers,
                                                               make_asset, connection_counter):
    asset = make_asset()
    connection_counter.clear()
    assert client.get(f"/assets/{asset['asset_id']}/AdamYahya",
                      headers=admin_headers).status_code == 200
    # one for authentication (shared code) + one for asset, incidents, vulnerabilities
    assert len(connection_counter) == 2


def test_create_uses_one_transaction_besides_authentication(client, admin_headers,
                                                            asset_payload, connection_counter):
    assert client.post("/assets/AdamYahya", json=asset_payload,
                       headers=admin_headers).status_code == 201
    assert len(connection_counter) == 2          # authentication + the transaction


def test_update_uses_one_transaction_besides_authentication(client, admin_headers, make_asset,
                                                            connection_counter):
    make_asset()
    connection_counter.clear()
    assert client.put("/assets/1/AdamYahya", json={"status": "Inactive"},
                      headers=admin_headers).status_code == 200
    assert len(connection_counter) == 2


def test_failed_create_rolls_back_everything(client, admin_headers, asset_payload, monkeypatch):
    """The audit entry is written in the same transaction, so a failure there undoes the insert."""
    from asset_service import app as service
    from asset_service.tests.helpers import count_rows

    def failing_log(*args, **kwargs):
        raise RuntimeError("audit store down")
    monkeypatch.setattr(service, "log_event", failing_log)
    response = client.post("/assets/AdamYahya", json=asset_payload, headers=admin_headers)
    assert response.status_code == 500
    assert count_rows("assets") == 0


def test_json_keys_keep_insertion_order(client, admin_headers, make_asset):
    make_asset()
    text = client.get("/assets/1/AdamYahya", headers=admin_headers).get_data(as_text=True)
    # Sorted keys would put "department" before "operating_system"; the database
    # column order (operating_system first) proves the keys are not sorted.
    assert text.index('"operating_system"') < text.index('"department"')


def test_response_data_is_identical_whatever_the_key_order(client, admin_headers, make_asset):
    make_asset()
    data = client.get("/assets/1/AdamYahya", headers=admin_headers).get_json()["data"]
    assert sorted(data) == sorted([
        "asset_id", "asset_name", "asset_type", "ip_address", "operating_system", "department",
        "owner_id", "owner_name", "location", "criticality_level", "status", "created_at",
        "related_incidents", "related_vulnerabilities"])
