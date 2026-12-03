from werkzeug.security import generate_password_hash

from common import config
from common.validators import (
    choice, clean_text, validate_email, validate_password, validate_username,
)


class User:
    """A new user account. The constructor validates every field.

    The password is checked against the password rules straight away, but it
    is only hashed when :attr:`password_hash` is first read, which happens when
    the account is stored. Requests rejected afterwards (duplicate username or
    email, role not allowed) therefore skip the deliberately slow hash
    (Sprint II optimization 1, see user_service/profiling/README.md).

    :param full_name: the person's full name.
    :param username: unique login name, starts with a letter.
    :param email: email address.
    :param password: plain password (only used to create the hash).
    :param department: the person's department.
    :param role: one of the four roles, Regular User by default.
    :raises ValidationError: if any field is invalid.
    """

    def __init__(self, full_name, username, email, password, department,
                 role=config.ROLE_USER):
        self.full_name = clean_text(full_name, "full_name", max_length=100)
        self.username = validate_username(username)
        self.email = validate_email(email)
        self._plain_password = validate_password(password)
        self._password_hash = None
        self.department = clean_text(department, "department", max_length=100)
        self.role = choice(role, "role", config.ALL_ROLES)

    @property
    def password_hash(self):
        """The salted password hash, computed once on first use."""
        if self._password_hash is None:
            self._password_hash = generate_password_hash(self._plain_password)
            self._plain_password = None
        return self._password_hash
