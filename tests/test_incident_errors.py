"""HTTP error contracts and input boundaries for Service 3."""

import sqlite3

import pytest

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from common.errors import ValidationError
from incident_service import app, repository
from incident_service.models import MAX_ID, incident_id, investigation_note


@pytest.fixture
def incident_api(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "incidents.db"))
    init_schema()
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (username, full_name, email, password_hash, department, role) "
            "VALUES (?, ?, ?, 'unused', 'Security', ?)",
            [(name, name, f"{name}@example.test", role) for name, role in (
                ("administrator", config.ROLE_ADMIN), ("reporter", config.ROLE_USER),
                ("analyst", config.ROLE_ANALYST),
            )],
        )
        conn.execute(
            "INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, criticality_level) "
            "VALUES ('Sample asset', 'Server', '192.0.2.10', 'Security', 2, 'High')"
        )
    client = app.app.test_client()
    headers = {
        role: {"Authorization": "Bearer " + create_token({"user_id": user_id, "role": role})}
        for user_id, role in ((1, config.ROLE_ADMIN), (2, config.ROLE_USER))
    }
    return client, headers


def incident_payload(**changes):
    return {"title": "Access review", "description": "Investigate repeated account alerts.",
            "category": "Access", "severity_level": "High", "reporter_id": 2, "asset_id": 1, **changes}


def test_create_retrieve_and_list_at_title_limit(incident_api):
    client, headers = incident_api
    created = client.post(app.BASE_ROUTE, json=incident_payload(title="a" * 255),
                          headers=headers[config.ROLE_USER])
    assert created.status_code == 201
    incident = created.get_json()["data"]
    assert incident["title"] == "a" * 255
    assert incident["status"] == "Open"
    retrieved = client.get(f"{app.BASE_ROUTE}/{incident['incident_id']}", headers=headers[config.ROLE_USER])
    assert retrieved.get_json()["data"] == incident
    result = client.get(app.BASE_ROUTE, headers=headers[config.ROLE_ADMIN]).get_json()["data"]
    assert [item["incident_id"] for item in result] == [incident["incident_id"]]


def test_missing_required_fields_returns_400(incident_api):
    client, headers = incident_api
    response = client.post(app.BASE_ROUTE, json={"title": "Partial"}, headers=headers[config.ROLE_ADMIN])
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_malformed_request_returns_400(incident_api):
    client, headers = incident_api
    response = client.post(app.BASE_ROUTE, data="{", content_type="application/json",
                           headers=headers[config.ROLE_ADMIN])
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_anonymous_and_forbidden_requests_are_distinct(incident_api):
    client, headers = incident_api
    assert client.get(app.BASE_ROUTE).status_code == 401
    assert client.get(app.BASE_ROUTE, headers=headers[config.ROLE_USER]).status_code == 403


def test_missing_valid_id_returns_404_and_invalid_id_returns_400(incident_api):
    client, headers = incident_api
    assert client.get(f"{app.BASE_ROUTE}/{MAX_ID}", headers=headers[config.ROLE_ADMIN]).status_code == 404
    assert client.get(f"{app.BASE_ROUTE}/{MAX_ID + 1}", headers=headers[config.ROLE_ADMIN]).status_code == 400


@pytest.mark.parametrize("value", [False, -1, 0, MAX_ID + 1, "9" * 21])
def test_incident_id_invalid_boundaries_raise_validation_error(value):
    with pytest.raises(ValidationError):
        incident_id(value)


def test_note_validation_at_exact_length():
    assert investigation_note("a" * 4000) == "a" * 4000
    with pytest.raises(ValidationError):
        investigation_note("a" * 4001)


@pytest.mark.parametrize("failure", [RuntimeError, sqlite3.OperationalError])
def test_unexpected_errors_are_redacted_and_logged(incident_api, monkeypatch, caplog, failure):
    client, headers = incident_api

    def fail():
        raise failure("private test diagnosis")

    monkeypatch.setattr(repository, "get_all", fail)
    response = client.get(app.BASE_ROUTE, headers=headers[config.ROLE_ADMIN])

    assert response.status_code == 500
    assert response.get_json() == {"status": "error", "message": "Internal server error"}
    assert "private test diagnosis" in caplog.text


def test_inaccessible_sqlite_returns_503_and_recovers(incident_api, tmp_path, monkeypatch):
    client, headers = incident_api
    with monkeypatch.context() as isolated:
        isolated.setattr(config, "DB_PATH", str(tmp_path / "missing" / "internal.db"))
        response = client.get(app.BASE_ROUTE, headers=headers[config.ROLE_ADMIN])
    assert response.status_code == 503
    assert response.get_json() == {"status": "error", "message": "Incident data store is unavailable"}
    assert client.get(app.BASE_ROUTE, headers=headers[config.ROLE_ADMIN]).status_code == 200



def test_write_paths_only_load_notes_for_returned_detail(incident_api, monkeypatch):
    client, headers = incident_api
    admin = headers[config.ROLE_ADMIN]
    created = client.post(app.BASE_ROUTE, json=incident_payload(), headers=admin)
    assert created.status_code == 201
    path = f"{app.BASE_ROUTE}/{created.get_json()['data']['incident_id']}"
    note = client.post(path + "/notes", json={"note_content": "Original note"}, headers=admin)
    assert note.status_code == 201

    note_reads = []
    validations = []
    fetch_all = repository.fetch_all

    def count_notes(query, params=(), conn=None):
        if "FROM investigation_notes" in query:
            note_reads.append("notes")
        return fetch_all(query, params, conn)

    monkeypatch.setattr(repository, "fetch_all", count_notes)
    monkeypatch.setattr(app, "check_analyst_via_api", validations.append)

    assigned = client.put(path + "/assign", json={"analyst_id": 3}, headers=admin)
    assert assigned.status_code == 200
    assert assigned.get_json()["data"]["investigation_notes"] == [note.get_json()["data"]]
    assert validations == [3]
    assert note_reads == ["notes"]
    note_reads.clear()

    updated = client.put(path + "/status", json={"status": "Under Investigation"}, headers=admin)
    assert updated.status_code == 200
    assert updated.get_json()["data"]["investigation_notes"] == [note.get_json()["data"]]
    assert note_reads == ["notes"]
    note_reads.clear()

    added = client.post(path + "/notes", json={"note_content": "New note"}, headers=admin)
    assert added.status_code == 201
    assert note_reads == []
    retrieved = client.get(path, headers=admin)
    assert retrieved.get_json()["data"]["investigation_notes"] == [note.get_json()["data"], added.get_json()["data"]]
