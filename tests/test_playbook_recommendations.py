from threading import Thread

import pytest
import requests
from werkzeug.serving import make_server

from api_test_case import QuietHandler
from common.db import fetch_all, get_connection
from incident_service.app import BASE_ROUTE as INCIDENT_ROUTE, app as incident_app
from playbook_service import incident_client, recommendations, repository
from playbook_service.app import BASE_ROUTE
from playbook_service.models import MAX_ID
from s9_fixtures import s9

ROUTE = BASE_ROUTE + "/recommendations"


@pytest.fixture
def incidents(s9, monkeypatch):
    server = make_server("127.0.0.1", 0, incident_app, threaded=True, request_handler=QuietHandler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    monkeypatch.setenv("INCIDENTS_SERVICE_URL", f"http://127.0.0.1:{server.server_port}/")

    def create(category, severity, assigned=True):
        result = incident_app.test_client().post(INCIDENT_ROUTE, headers=s9.headers["admin"], json={
            "title": "Fixture incident", "description": "Private incident content",
            "category": category, "severity_level": severity, "asset_id": 1, "reporter_id": 3,
        })
        assert result.status_code == 201, result.get_json()
        incident_id = result.get_json()["data"]["incident_id"]
        if assigned:
            with get_connection() as conn:
                conn.execute("UPDATE incidents SET assigned_analyst_id = 2 WHERE incident_id = ?",
                             (incident_id,))
        return incident_id

    try:
        yield create
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def business_snapshot():
    return [fetch_all(f"SELECT * FROM {table} ORDER BY 1")
            for table in ("incidents", "playbooks", "response_actions", "response_action_history",
                          "notifications", "logs")]


def test_ranks_by_exact_category_then_severity_and_is_read_only(s9, incidents):
    incident = incidents("Credential Abuse", "High")
    lower = s9.create_playbook(name="Medium severity", category="Credential Abuse", severity="Medium")
    exact = s9.create_playbook(name="First High severity", category="credential   abuse")
    critical = s9.create_playbook(name="Critical severity", category="Credential Abuse", severity="Critical")
    second = s9.create_playbook(name="Second High severity", category="CREDENTIAL ABUSE")
    s9.create_playbook(name="Different category", category="Phishing")
    s9.create_playbook(name="Too low", category="Credential Abuse", severity="Low")
    assert s9.client.post(f"{BASE_ROUTE}/{exact}/actions", headers=s9.headers["analyst"],
                          json={"action_description": "Document the response", "step_number": 1}).status_code == 201
    before = business_snapshot()
    path = f"{ROUTE}/{incident}"
    response = s9.client.get(path, headers=s9.headers["analyst"])
    assert response.status_code == 200, response.get_json()
    assert response.headers["Cache-Control"] == "no-store"
    payload = response.get_json()["data"]
    assert payload["incident"] == {
        "incident_id": incident, "category": "Credential Abuse", "severity_level": "High",
    }
    ranked = payload["recommendations"]
    assert [row["playbook_id"] for row in ranked] == [exact, second, critical, lower]
    assert [row["rank"] for row in ranked] == [1, 2, 3, 4]
    assert [row["severity_distance"] for row in ranked] == [0, 0, 1, 1]
    assert all(set(row) == {"rank", "playbook_id", "playbook_name", "incident_category",
                            "severity_level", "severity_distance", "reasons"} for row in ranked)
    assert ranked[0]["reasons"] == ["Category matches the incident", "Severity matches the incident"]
    assert ranked[2]["reasons"][-1] == "Severity is one level from the incident"
    assert response.get_json() == s9.client.get(path, headers=s9.headers["analyst"]).get_json()
    assert payload == s9.client.get(path, headers=s9.headers["auditor"]).get_json()["data"]
    assert before == business_snapshot()


def test_empty_result_and_different_incident(s9, incidents):
    malware = incidents("Malware", "High")
    phishing = incidents("Phishing", "Medium")
    unmatched = incidents("Power Interruption", "Critical")
    first = s9.create_playbook()
    second = s9.create_playbook(category="Phishing", severity="Medium")
    for incident, expected in ((malware, [first]), (phishing, [second]), (unmatched, [])):
        data = s9.client.get(f"{ROUTE}/{incident}", headers=s9.headers["analyst"]).get_json()["data"]
        assert [item["playbook_id"] for item in data["recommendations"]] == expected


def test_existing_incident_visibility_and_role_policies(s9, incidents):
    assigned = incidents("Malware", "High")
    unassigned = incidents("Malware", "High", assigned=False)
    base = f"{ROUTE}/{assigned}"
    assert s9.client.get(base).status_code == 401
    assert s9.client.get(base, headers=s9.headers["employee"]).status_code == 403
    denied = s9.client.get(base, headers=s9.headers["other_analyst"])
    assert denied.status_code == 403
    assert denied.get_json() == {"status": "error", "message": "Incident is not accessible"}
    assert s9.client.get(f"{ROUTE}/{unassigned}", headers=s9.headers["analyst"]).status_code == 403
    assert s9.client.get(f"{ROUTE}/{unassigned}", headers=s9.headers["admin"]).status_code == 200
    assert s9.client.get(f"{ROUTE}/{MAX_ID}", headers=s9.headers["admin"]).status_code == 404
    assert s9.client.get(f"{ROUTE}/{MAX_ID}", headers=s9.headers["analyst"]).get_json() == denied.get_json()


@pytest.mark.parametrize("bad_id", ["0", "-1", "bad", str(MAX_ID + 1)])
def test_invalid_id_does_not_call_incident_service(s9, monkeypatch, bad_id):
    def unexpected(*args):
        pytest.fail("Invalid identifiers should never leave S9")

    monkeypatch.setattr(incident_client, "fetch_incident", unexpected)
    assert s9.client.get(f"{ROUTE}/{bad_id}", headers=s9.headers["admin"]).status_code == 400


def test_incomplete_and_unknown_metadata_are_excluded():
    rows = [{"incident_category": None}, {"incident_category": "Malware"},
            {"incident_category": "Malware", "severity_level": "Urgent"},
            {"incident_category": "Malware", "severity_level": "Low"}]
    assert recommendations.rank({"category": "Malware", "severity_level": "High"}, rows) == []


def test_transport_timeout_fails_closed_and_does_not_rank(s9, monkeypatch):
    def timeout(*args, **kwargs):
        assert kwargs["headers"] == s9.headers["analyst"]
        assert kwargs["allow_redirects"] is False
        raise requests.Timeout("internal network address")

    def unexpected():
        pytest.fail("S9 must not load playbooks before S3 grants access")

    monkeypatch.setattr(incident_client.requests, "get", timeout)
    monkeypatch.setattr(repository, "recommendation_candidates", unexpected)
    response = s9.client.get(f"{ROUTE}/1", headers=s9.headers["analyst"])
    assert response.status_code == 503
    assert response.get_json() == {"status": "error", "message": "The incidents service is unavailable"}


@pytest.mark.parametrize(("status", "body", "expected"), [
    (401, '{}', 401), (302, '{}', 503), (503, '{}', 503), (200, 'invalid', 503),
    (200, '[]', 503), (200, '{"status":"error"}', 503),
    (200, '{"status":"success","data":[]}', 503),
    (200, '{"status":"success","data":{"incident_id":2,"category":"Malware","severity_level":"High"}}', 503),
    (200, '{"status":"success","data":{"incident_id":1,"category":"","severity_level":"High"}}', 503),
    (200, '{"status":"success","data":{"incident_id":1,"category":"Malware","severity_level":"Unknown"}}', 503),
])
def test_invalid_or_failed_incident_service_responses(s9, monkeypatch, status, body, expected):
    upstream = requests.Response()
    upstream.status_code = status
    upstream._content = body.encode("utf8")
    monkeypatch.setattr(incident_client.requests, "get", lambda *args, **kwargs: upstream)
    response = s9.client.get(f"{ROUTE}/1", headers=s9.headers["admin"])
    assert response.status_code == expected
    assert "data" not in response.get_json()
