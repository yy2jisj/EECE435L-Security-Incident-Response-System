"""Deterministic quota and concurrent HTTP tests for Notifications and Alerts."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from common.db import fetch_all, fetch_one, get_connection
from notification_service import repository
from notification_service.app import BASE_ROUTE, app
from notification_service.models import Notification
from notification_service.rate_limit import FixedWindowLimiter, LIMITERS_KEY, configured_limits
from s8_fixtures import payload, s8_fixture


class Clock:
    now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    timer = Clock()
    limits = configured_limits({
        "NOTIFICATION_CREATE_LIMIT": "2",
        "NOTIFICATION_SEARCH_LIMIT": "3",
        "NOTIFICATION_CREATE_WINDOW_SECONDS": "10",
        "NOTIFICATION_SEARCH_WINDOW_SECONDS": "20",
    }, clock=timer)
    monkeypatch.setitem(app.extensions, LIMITERS_KEY, limits)
    return timer


def test_fixed_window_counts_boundary_rounds_retry_and_recovers():
    clock = Clock()
    limiter = FixedWindowLimiter(2, 10, 16, clock=clock)
    assert limiter.check(1) is None
    assert limiter.check(1) is None
    assert limiter.check(1) == 10
    assert limiter.check(2) is None
    clock.advance(9.75)
    assert limiter.check(1) == 1
    clock.advance(0.25)
    assert limiter.check(1) is None


def test_bounded_windows_cleanup_does_not_evict_active_allowances():
    clock = Clock()
    limiter = FixedWindowLimiter(1, 10, 2, clock=clock)
    assert limiter.check(1) is None
    clock.advance(1)
    assert limiter.check(2) is None
    assert limiter.check(3) == 9
    assert limiter.check(1) == 9
    assert set(limiter._windows) == {1, 2}
    clock.advance(9)
    assert limiter.check(3) is None
    assert set(limiter._windows) == {2, 3}
    clock.advance(10)
    assert limiter.check(4) is None
    assert set(limiter._windows) == {4}


@pytest.mark.parametrize(("key", "value"), [
    ("NOTIFICATION_CREATE_LIMIT", "0"),
    ("NOTIFICATION_CREATE_LIMIT", "100001"),
    ("NOTIFICATION_SEARCH_LIMIT", "10.5"),
    ("NOTIFICATION_SEARCH_LIMIT", "١"),
    ("NOTIFICATION_SEARCH_WINDOW_SECONDS", "3601"),
    ("NOTIFICATION_CREATE_WINDOW_SECONDS", "-1"),
    ("NOTIFICATION_RATE_MAX_USERS", "65537"),
    ("NOTIFICATION_RATE_MAX_USERS", "9" * 1000),
])
def test_invalid_environment_configuration_is_rejected(key, value):
    with pytest.raises(ValueError, match=key):
        configured_limits({key: value})


def test_independent_environment_limits_and_window_lengths():
    clock = Clock()
    limits = configured_limits({
        "NOTIFICATION_CREATE_LIMIT": "1", "NOTIFICATION_SEARCH_LIMIT": "2",
        "NOTIFICATION_CREATE_WINDOW_SECONDS": "4", "NOTIFICATION_SEARCH_WINDOW_SECONDS": "8",
    }, clock=clock)
    assert limits["create"].check(1) is None
    assert limits["create"].check(1) == 4
    assert limits["search"].check(1) is None
    assert limits["search"].check(1) is None
    assert limits["search"].check(1) == 8


def test_create_quota_uses_the_authenticated_account_and_never_writes_on_429(s8_fixture, clock):
    client, headers = s8_fixture.client, s8_fixture.headers
    assert client.post(BASE_ROUTE, json=payload()).status_code == 401
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["recipient"]).status_code == 403
    for _ in range(2):
        assert client.post(BASE_ROUTE, json=payload(), headers=headers["admin"]).status_code == 201
    response = client.post(BASE_ROUTE, json=payload(user_id=2), headers=headers["admin"])
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "10"
    assert response.get_json() == {"status": "error", "message": "Notification request limit exceeded"}
    assert fetch_one("SELECT count(*) AS total FROM notifications")["total"] == 2
    assert fetch_one("SELECT count(*) AS total FROM logs WHERE action='Notification created'")["total"] == 2
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["second_admin"]).status_code == 201
    clock.advance(10)
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["admin"]).status_code == 201


def test_search_quota_preserves_privacy_and_is_independent_of_create(s8_fixture, clock):
    client, headers = s8_fixture.client, s8_fixture.headers
    search = f"{BASE_ROUTE}/search?severity_level=High"
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["admin"]).status_code == 201
    assert client.get(search).status_code == 401
    assert client.get(search, headers=headers["recipient"]).status_code == 403
    assert client.get(f"{BASE_ROUTE}/search?user_id=3", headers=headers["analyst"]).status_code == 403
    for _ in range(3):
        assert client.get(search, headers=headers["admin"]).status_code == 200
    response = client.get(search, headers=headers["admin"])
    assert response.status_code == 429 and response.headers["Retry-After"] == "20"
    assert client.get(search, headers=headers["analyst"]).get_json()["data"] == []
    assert client.get(search, headers=headers["auditor"]).status_code == 200
    assert client.post(BASE_ROUTE, json=payload(), headers=headers["admin"]).status_code == 201
    clock.advance(20)
    assert client.get(search, headers=headers["admin"]).status_code == 200


def test_concurrent_authenticated_creates_cannot_exceed_the_limit(s8_fixture, clock):
    authorization = s8_fixture.headers["admin"]

    def request(_):
        with app.test_client() as client:
            response = client.post(BASE_ROUTE, json=payload(), headers=authorization)
            return response.status_code, response.headers.get("Retry-After")

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(request, range(16)))
    assert results.count((201, None)) == 2
    assert results.count((429, "10")) == 14
    assert fetch_one("SELECT count(*) AS total FROM notifications")["total"] == 2


def test_transactional_notification_path_still_operates_at_http_limit(s8_fixture, clock):
    client, admin = s8_fixture.client, s8_fixture.headers["admin"]
    for _ in range(2):
        assert client.post(BASE_ROUTE, json=payload(), headers=admin).status_code == 201
    assert client.post(BASE_ROUTE, json=payload(), headers=admin).status_code == 429
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO assets (asset_name,asset_type,ip_address,department,owner_id,criticality_level) "
            "VALUES ('Transactional test', 'Server', '192.0.2.40', 'Security', 3, 'High')"
        )
        conn.execute(
            "INSERT INTO incidents (title,description,category,severity_level,reporter_id,asset_id) "
            "VALUES ('Sample incident','Review sample incident','Access','High',3,1)"
        )
        repository.insert_notification(Notification(**payload(notification_type="Incident Assignment")),
                                       conn, incident_id=1)

    with pytest.raises(RuntimeError, match="rollback"):
        with get_connection() as conn:
            repository.insert_notification(Notification(**payload(title="Rolled back")), conn, incident_id=1)
            raise RuntimeError("rollback")
    assert fetch_all("SELECT notification_type FROM notifications WHERE incident_id=1") == [
        {"notification_type": "Incident Assignment"},
    ]
