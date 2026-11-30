import sqlite3

import pytest

from common import config
from common.db import fetch_all, fetch_one, get_connection
from common.errors import ValidationError
from playbook_service import app as views, repository
from playbook_service.app import BASE_ROUTE, ROUTE_PREFIX
from playbook_service.models import MAX_ID, Playbook, ResponseAction, playbook_id
from s9_fixtures import playbook_body, s9


@pytest.mark.parametrize("value", ["", "0", "-3", "9" * 30, str(MAX_ID + 1)])
def test_invalid_ids_raise(value):
    with pytest.raises(ValidationError):
        playbook_id(value)


def test_model_boundaries():
    playbook = Playbook("N" * 255, "D" * 4000, "X" * 100, "Critical")
    assert len(playbook.incident_category) == 100
    assert playbook_id("0" * 40 + str(MAX_ID)) == MAX_ID
    assert ResponseAction("S" * 4000, MAX_ID).step_number == MAX_ID
    with pytest.raises(ValidationError):
        ResponseAction("Example step", MAX_ID + 1)
    with pytest.raises(ValidationError):
        Playbook("N" * 256, "Description", "Category", "Low")


def test_request_error_contracts(s9):
    client, headers = s9.client, s9.headers
    assert client.get(BASE_ROUTE).status_code == 401
    assert client.get(BASE_ROUTE, headers=headers["employee"]).status_code == 403
    assert client.post(BASE_ROUTE, headers=headers["admin"], json={}).status_code == 400
    assert client.post(BASE_ROUTE, headers=headers["admin"], json={
        **playbook_body(), "created_by": 3,
    }).status_code == 400
    assert client.get(f"{BASE_ROUTE}/{MAX_ID}", headers=headers["auditor"]).status_code == 404
    assert client.delete(f"{BASE_ROUTE}/{MAX_ID}", headers=headers["admin"]).status_code == 404
    assert client.post(f"{BASE_ROUTE}/{MAX_ID}/actions", headers=headers["analyst"], json={
        "action_description": "Check scope", "step_number": 1,
    }).status_code == 404


def test_assignment_validation_reopening_and_history_order(s9):
    client, headers = s9.client, s9.headers
    root = f"{BASE_ROUTE}/{s9.create_playbook()}"
    step = client.post(f"{root}/actions", headers=headers["analyst"],
                       json={"action_description": "Verify case owner", "step_number": 1}).get_json()["data"]
    action = f"{ROUTE_PREFIX}/actions/{step['action_id']}/status"
    assert client.put(f"{ROUTE_PREFIX}/actions/{MAX_ID}/status", headers=headers["analyst"],
                      json={"status": "Completed"}).status_code == 404
    assert client.put(action, headers=headers["analyst"],
                      json={"assigned_user_id": MAX_ID}).status_code == 404
    with get_connection() as conn:
        conn.execute("UPDATE users SET account_status = 'Inactive' WHERE user_id = 5")
    assert client.put(action, headers=headers["analyst"], json={"assigned_user_id": 5}).status_code == 400

    done = client.put(action, headers=headers["analyst"], json={
        "status": "Completed", "assigned_user_id": 2, "completion_date": "2020-01-02",
    })
    assert done.get_json()["data"]["completion_date"] == "2020-01-02"
    open_again = client.put(action, headers=headers["analyst"], json={
        "status": "Pending", "assigned_user_id": None,
    }).get_json()["data"]
    assert open_again["status"] == "Pending"
    assert open_again["completion_date"] is None
    assert open_again["assigned_user_id"] is None
    history = client.get(root, headers=headers["auditor"]).get_json()["data"]["action_history"]
    assert [row["status"] for row in history] == ["Pending", "Completed", "Pending"]


@pytest.mark.parametrize("error", (RuntimeError, sqlite3.OperationalError))
def test_unexpected_failure_keeps_private_message_on_server(s9, monkeypatch, caplog, error):
    def fail():
        raise error("private playbook diagnostic")

    monkeypatch.setattr(repository, "get_all", fail)
    result = s9.client.get(BASE_ROUTE, headers=s9.headers["admin"])
    assert result.status_code == 500
    assert result.get_json() == {"status": "error", "message": "Internal server error"}
    assert "private playbook diagnostic" in caplog.text


def test_actual_database_outage_then_recovery(s9, tmp_path, monkeypatch):
    with monkeypatch.context() as outage:
        outage.setattr(config, "DB_PATH", str(tmp_path / "missing-directory" / "private.db"))
        response = s9.client.get(BASE_ROUTE, headers=s9.headers["admin"])
        assert response.status_code == 503
        assert response.get_json() == {"status": "error", "message": "Playbook data store is unavailable"}
    assert s9.client.get(BASE_ROUTE, headers=s9.headers["admin"]).get_json()["data"] == []


def test_action_and_history_roll_back_together(s9, monkeypatch):
    playbook = s9.create_playbook()

    def fail(*args, **kwargs):
        raise RuntimeError("forced audit write failure")

    monkeypatch.setattr(views, "log_event", fail)
    response = s9.client.post(f"{BASE_ROUTE}/{playbook}/actions", headers=s9.headers["analyst"],
                              json={"action_description": "Review this incident", "step_number": 1})
    assert response.status_code == 500
    assert fetch_all("SELECT * FROM response_actions") == []
    assert fetch_all("SELECT * FROM response_action_history") == []
    assert fetch_one("SELECT playbook_id FROM playbooks") == {"playbook_id": playbook}
