from datetime import date

import pytest
from werkzeug.datastructures import MultiDict

from common import config
from common.errors import ApiError, ValidationError
from report_service import analytics, sources
from report_service.app import BASE_ROUTE, app


@pytest.mark.parametrize("pairs", [
    [("days", "0")], [("days", "91")], [("end", "2026-02-29")],
    [("end", "20260901")], [("days", "1"), ("days", "2")], [("unit", "weeks")],
    [("end", "0001-01-01"), ("days", "2")],
])
def test_invalid_window(pairs):
    with pytest.raises(ValidationError):
        analytics.window(MultiDict(pairs), date(2026, 11, 30))


def test_endpoint_limits_and_ties(identities, monkeypatch):
    records = [{"creation_date": "2024-02-29", "severity_level": "High", "asset_id": i}
               for i in range(6, 0, -1)]
    records.append(dict(records[0], creation_date="2024-02-27"))
    monkeypatch.setattr(sources, "get_incidents", lambda: records)
    client = app.test_client()
    url = BASE_ROUTE + "/analytics/incidents?days=3&end=2024-03-01"
    assert client.get(url).status_code == 401
    assert client.get(url, headers=identities[config.ROLE_ANALYST]).status_code == 403
    for role in (config.ROLE_ADMIN, config.ROLE_AUDITOR):
        response = client.get(url, headers=identities[role])
        assert response.status_code == 200
        data = response.json["data"]
        assert [d["incidents"] for d in data["daily"]] == [0, 6, 0]
        assert data["total_incidents"] == data["affected_asset_count"] == data["by_severity"]["High"] == 6
        assert [r["asset_id"] for r in data["top_assets"]] == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("records", [[{}], [None], [{"creation_date": "bad"}]])
def test_malformed_source(records):
    with pytest.raises(ApiError) as exc:
        analytics.incident_trends(records, date.today(), date.today())
    assert exc.value.status_code == 503


def test_default_window_and_empty_totals():
    start, end = analytics.window(MultiDict(), date(2024, 1, 1))
    assert start == date(2023, 12, 26)
    result = analytics.incident_trends([], start, end)
    assert sum(result["by_severity"].values()) == result["total_incidents"] == 0
    assert len(result["daily"]) == 7
