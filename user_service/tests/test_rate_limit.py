"""Rate limiting and throttling (Sprint II enhancement 2).

Implemented by: Adam Yahya
"""
import pytest

from common.db import fetch_all, fetch_one
from database.init_db import ADMIN_PASSWORD
from user_service import rate_limit

from .conftest import PASSWORD


class FakeTime:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now


@pytest.fixture
def fake_time(monkeypatch):
    fake = FakeTime()
    monkeypatch.setattr(rate_limit, "clock", fake)
    return fake


def bad_login(client):
    return client.post("/users/login/AdamYahya",
                       json={"username": "admin", "password": "wrong-password"})


def good_login(client):
    return client.post("/users/login/AdamYahya",
                       json={"username": "admin", "password": ADMIN_PASSWORD})


# --- configuration parsing -------------------------------------------------

@pytest.mark.parametrize("text, expected", [("10/60", (10, 60)), (" 3 / 5 ", (3, 5)),
                                            ("1/1", (1, 1))])
def test_parse_limit_accepts_requests_per_seconds(text, expected):
    assert rate_limit.parse_limit(text) == expected


@pytest.mark.parametrize("text", ["", "10", "0/60", "10/0", "-1/60", "ten/60", "10/60/2", None])
def test_parse_limit_rejects_malformed_values(text):
    with pytest.raises(ValueError):
        rate_limit.parse_limit(text)


def test_invalid_configuration_falls_back_to_the_default(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "unlimited")
    response = bad_login(client)
    assert response.headers["X-RateLimit-Limit"] == "10"      # default, not "off"


def test_unknown_bucket_is_a_programming_error():
    with pytest.raises(KeyError):
        rate_limit.rate_limited("no-such-bucket")


# --- permitted and rejected requests ---------------------------------------

def test_requests_under_the_limit_are_permitted_with_headers(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "3/60")
    remaining = []
    for _ in range(3):
        response = good_login(client)
        assert response.status_code == 200
        assert response.headers["X-RateLimit-Limit"] == "3"
        remaining.append(response.headers["X-RateLimit-Remaining"])
    assert remaining == ["2", "1", "0"]


def test_request_over_the_limit_gets_429_with_retry_after(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "3/60")
    for _ in range(3):
        assert bad_login(client).status_code == 401           # wrong passwords count too
    fake_time.now += 20
    response = good_login(client)                             # even the right password
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "40"
    assert response.headers["X-RateLimit-Remaining"] == "0"
    body = response.get_json()
    assert body["status"] == "error"
    assert "3 per 60 seconds" in body["message"]
    assert "token" not in body


def test_malformed_requests_are_counted_before_validation(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "2/60")
    for _ in range(2):
        response = client.post("/users/login/AdamYahya", data="{broken",
                               content_type="application/json")
        assert response.status_code == 400
    assert bad_login(client).status_code == 429


def test_sliding_window_frees_a_slot_when_the_oldest_request_expires(
        client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "2/60")
    bad_login(client)                                         # t = 0
    fake_time.now += 30
    bad_login(client)                                         # t = 30
    assert bad_login(client).status_code == 429               # t = 30, full
    fake_time.now += 30.5                                     # t = 60.5: first one expired
    assert bad_login(client).status_code == 401
    assert bad_login(client).status_code == 429               # second one still counts


def test_rejected_requests_do_not_extend_the_block(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    bad_login(client)
    for _ in range(20):
        assert bad_login(client).status_code == 429
    fake_time.now += 61
    assert bad_login(client).status_code == 401


def test_limits_are_per_client_address(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    bad_login(client)
    assert bad_login(client).status_code == 429
    other = client.post("/users/login/AdamYahya",
                        json={"username": "admin", "password": "wrong-password"},
                        environ_base={"REMOTE_ADDR": "10.0.0.7"})
    assert other.status_code == 401


def test_x_forwarded_for_cannot_be_used_to_dodge_the_limit(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    bad_login(client)
    spoofed = client.post("/users/login/AdamYahya",
                          json={"username": "admin", "password": "wrong-password"},
                          headers={"X-Forwarded-For": "203.0.113.9"})
    assert spoofed.status_code == 429


def test_buckets_are_independent(client, monkeypatch, fake_time, admin_headers):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    assert bad_login(client).status_code == 429               # admin_headers used the slot
    assert client.get("/users/AdamYahya", headers=admin_headers).status_code == 200


def test_register_and_listing_are_limited(client, monkeypatch, fake_time, admin_headers):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_REGISTER", "1/60")
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LIST_USERS", "1/60")
    body = {"full_name": "Rate Test", "username": "ratetest", "email": "rate@example.test",
            "password": PASSWORD, "department": "Security"}
    assert client.post("/users/register/AdamYahya", json=body).status_code == 201
    assert client.post("/users/register/AdamYahya", json=body).status_code == 429
    assert client.get("/users/AdamYahya", headers=admin_headers).status_code == 200
    assert client.get("/users/AdamYahya", headers=admin_headers).status_code == 429


def test_unlimited_endpoints_have_no_rate_limit_headers(client, admin_headers, fake_time):
    response = client.get("/users/admin/AdamYahya", headers=admin_headers)
    assert response.status_code == 200
    assert "X-RateLimit-Limit" not in response.headers


def test_limits_can_be_switched_off(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_ENABLED", "0")
    for _ in range(5):
        assert bad_login(client).status_code == 401


# --- storage and audit -----------------------------------------------------

def test_one_audit_entry_per_blocked_window(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "1/60")
    bad_login(client)
    for _ in range(5):
        bad_login(client)
    entries = fetch_all("SELECT description, severity_level FROM logs "
                        "WHERE action = 'Rate limit exceeded'")
    assert len(entries) == 1
    assert entries[0]["severity_level"] == "Warning"
    assert "1 requests per 60 s on 'login'" in entries[0]["description"]

    fake_time.now += 61                                       # next window, next block
    bad_login(client)
    bad_login(client)
    count = fetch_one("SELECT COUNT(*) AS n FROM logs WHERE action = 'Rate limit exceeded'")
    assert count["n"] == 2


def test_rejected_requests_are_not_stored(client, monkeypatch, fake_time):
    monkeypatch.setenv("SERVICE1_RATE_LIMIT_LOGIN", "2/60")
    for _ in range(50):
        bad_login(client)
    rows = fetch_one("SELECT COUNT(*) AS n FROM rate_limit_hits")
    assert rows["n"] == 3                                     # 2 accepted + 1 marker


def test_old_rows_are_cleaned_up(client, monkeypatch, fake_time):
    bad_login(client)
    fake_time.now += rate_limit.CLEANUP_AFTER_SECONDS + 1
    good_login(client)
    rows = fetch_all("SELECT hit_at FROM rate_limit_hits")
    assert [row["hit_at"] for row in rows] == [fake_time.now]
