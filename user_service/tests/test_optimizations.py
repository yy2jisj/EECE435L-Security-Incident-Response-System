"""Regression tests that keep the three Sprint II optimizations in place."""
import pytest

from common.db import get_connection
from user_service import models, repository
from user_service.models import User

NEW_USER = {"full_name": "Lina Haddad", "username": "lina", "email": "lina@example.com",
            "password": "LinaPass2026", "department": "Finance"}


@pytest.fixture
def hash_counter(monkeypatch):
    """Count calls to the slow password hash used by the User model."""
    calls = []
    real = models.generate_password_hash

    def counting(password):
        calls.append(password)
        return real(password)

    monkeypatch.setattr(models, "generate_password_hash", counting)
    return calls


def test_user_hashes_password_only_when_needed(hash_counter):
    user = User("A B", "lazy", "lazy@example.com", "LazyPass123", "IT")
    assert hash_counter == []                       # validated, not hashed yet
    first = user.password_hash
    assert user.password_hash == first and len(hash_counter) == 1   # computed once
    assert user._plain_password is None             # plain text dropped after hashing


def test_rejected_registration_never_hashes(client, hash_counter):
    assert client.post("/users/register/AdamYahya", json=NEW_USER).status_code == 201
    assert len(hash_counter) == 1
    duplicate = client.post("/users/register/AdamYahya",
                            json={**NEW_USER, "email": "other@example.com"})
    assert duplicate.status_code == 409
    assert len(hash_counter) == 1                   # optimization 1


def test_invalid_password_is_still_rejected_before_any_lookup(client):
    response = client.post("/users/register/AdamYahya", json={**NEW_USER, "password": "short"})
    assert response.status_code == 400


@pytest.mark.parametrize("sql, params", [
    ("SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ?", ("ADMIN", "admin")),
    ("SELECT user_id FROM users WHERE username = ? COLLATE NOCASE", ("ADMIN",)),
])
def test_username_lookups_use_the_nocase_index(sql, params):
    with get_connection() as conn:
        plan = " ".join(row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params))
    assert "users_username_nocase" in plan and "SCAN users" not in plan   # optimization 2


def test_get_all_returns_plain_dicts_in_column_order(make_user):
    make_user("regular1")
    users = repository.get_all()
    assert [u["username"] for u in users] == ["admin", "regular1"]
    assert list(users[0]) == [c.strip() for c in repository.PUBLIC_COLUMNS.split(",")]


def test_list_response_keeps_natural_key_order(client, admin_headers):
    body = client.get("/users/AdamYahya", headers=admin_headers).get_data(as_text=True)
    assert body.index('"status"') < body.index('"message"') < body.index('"data"')
    assert body.index('"user_id"') < body.index('"full_name"')      # optimization 3
