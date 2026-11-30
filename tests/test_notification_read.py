"""Verify the atomic S8 read transition with the original privacy contract."""

from common.db import execute, fetch_all
from notification_service.app import BASE_ROUTE
from s8_fixtures import payload, s8_fixture


def test_read_transition_keeps_visibility_timestamp_and_audit(s8_fixture):
    client, headers = s8_fixture.client, s8_fixture.headers
    created = client.post(BASE_ROUTE, json=payload(), headers=headers["admin"])
    assert created.status_code == 201
    notification = created.get_json()["data"]
    detail = f"{BASE_ROUTE}/{notification['notification_id']}"
    path = detail + "/read"

    assert client.put(path, headers=headers["analyst"]).status_code == 403
    assert client.get(detail, headers=headers["admin"]).get_json()["data"] == notification
    assert client.put(f"{BASE_ROUTE}/99999/read", headers=headers["admin"]).status_code == 404
    assert client.put(f"{BASE_ROUTE}/99999/read", headers=headers["recipient"]).status_code == 403
    assert client.put(path, headers=headers["auditor"]).status_code == 403

    first = client.put(path, headers=headers["recipient"])
    assert first.status_code == 200
    saved = first.get_json()["data"]
    assert saved["status"] == "Read" and saved["read_date"]
    assert saved["created_at"] == notification["created_at"]
    assert saved["user_id"] == notification["user_id"]
    assert client.put(path, headers=headers["admin"]).get_json()["data"] == saved

    execute("UPDATE notifications SET read_date = ? WHERE notification_id = ?",
            ("2026-01-03 04:05:06", notification["notification_id"]))
    assert client.put(path, headers=headers["recipient"]).get_json()["data"]["read_date"] == "2026-01-03 04:05:06"

    audit = fetch_all("SELECT user_id FROM logs WHERE action = 'Notification read' ORDER BY log_id")
    assert [entry["user_id"] for entry in audit] == [3, 1, 3]
