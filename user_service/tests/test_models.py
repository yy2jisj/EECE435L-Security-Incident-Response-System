"""Unit tests for the User model and the validation rules it applies."""
import pytest
from werkzeug.security import check_password_hash

from common import config
from common.errors import ValidationError
from user_service.models import User

VALID = dict(full_name="Adam Yahya", username="adam.y", email="Adam@Example.com",
             password="StrongPass1", department="IT Security")


def make(**changes):
    fields = {**VALID, **changes}
    return User(fields["full_name"], fields["username"], fields["email"],
                fields["password"], fields["department"],
                fields.get("role", config.ROLE_USER))


def test_valid_user_is_normalised():
    user = make(full_name="  Adam Yahya  ")
    assert user.full_name == "Adam Yahya"
    assert user.email == "adam@example.com"           # stored in lower case
    assert user.role == config.ROLE_USER               # default role


def test_password_is_hashed_not_stored():
    user = make()
    assert not hasattr(user, "password")
    assert user.password_hash != VALID["password"]
    assert check_password_hash(user.password_hash, VALID["password"])


@pytest.mark.parametrize("role, stored", [
    ("security administrator", config.ROLE_ADMIN),
    ("AUDITOR", config.ROLE_AUDITOR),
    (" Security Analyst ", config.ROLE_ANALYST),
])
def test_role_matching_ignores_case_and_spaces(role, stored):
    assert make(role=role).role == stored


@pytest.mark.parametrize("username", ["abc", "a" * 30, "a_b-c.d", "Z99"])
def test_username_boundaries_accepted(username):
    assert make(username=username).username == username


@pytest.mark.parametrize("username, reason", [
    ("ab", "too short (2 characters)"),
    ("a" * 31, "too long (31 characters)"),
    ("1abc", "starts with a digit"),
    ("ab cd", "contains a space"),
    ("ab$cd", "contains a symbol"),
])
def test_username_rules_rejected(username, reason):
    with pytest.raises(ValidationError):
        make(username=username)


@pytest.mark.parametrize("password", ["Abcdefg1", "A" + "b" * 126 + "1"])
def test_password_length_boundaries_accepted(password):
    assert len(password) in (8, 128)
    make(password=password)


@pytest.mark.parametrize("password, message", [
    ("Abcdef1", "at least 8 characters"),
    ("A" + "b" * 127 + "1", "at most 128 characters"),
    ("abcdefg1", "uppercase"),
    ("ABCDEFG1", "lowercase"),
    ("Abcdefgh", "digit"),
    (12345678, "must be text"),
])
def test_password_rules_rejected(password, message):
    with pytest.raises(ValidationError, match=message):
        make(password=password)


@pytest.mark.parametrize("email", ["no-at-sign", "a@b", "a@@b.com", "a@b.c", ""])
def test_invalid_email_rejected(email):
    with pytest.raises(ValidationError):
        make(email=email)


def test_unknown_role_rejected():
    with pytest.raises(ValidationError, match="role must be one of"):
        make(role="Superuser")


@pytest.mark.parametrize("field", ["full_name", "department"])
def test_text_fields_reject_control_characters_and_overflow(field):
    with pytest.raises(ValidationError, match="invalid characters"):
        make(**{field: "bad\x00value"})
    with pytest.raises(ValidationError, match="at most 100 characters"):
        make(**{field: "x" * 101})
    make(**{field: "x" * 100})                    # the boundary itself is fine
