import os
import sqlite3

from flask import Flask, g, request

from common import config
from common.audit import log_event
from common.auth import deny, roles_required
from common.errors import ApiError, ValidationError, error_response, register_error_handlers, success_response
from common.validators import check_fields, choice, get_json_body, read_filters
from notification_service import repository
from notification_service.models import (
    NOTIFICATION_TYPES, SEVERITIES, STATUSES, Notification, notification_id,
)
from notification_service.rate_limit import LIMITERS_KEY, configured_limits, rate_limit_response
from user_service import repository as users

SERVICE = "notifications"
BASE_ROUTE = "/Youssef-Al-Hajj-Youness/notifications"
OWNER_ROLES = (config.ROLE_USER, config.ROLE_ANALYST)

app = Flask(__name__)
register_error_handlers(app)
app.extensions[LIMITERS_KEY] = configured_limits(os.environ)

DATABASE_UNAVAILABLE_CODES = {
    sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_READONLY,
    sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL,
}


@app.errorhandler(sqlite3.OperationalError)
def handle_database_error(error):
    code = getattr(error, "sqlite_errorcode", None)
    if code is not None and (code & 0xff) in DATABASE_UNAVAILABLE_CODES:
        app.logger.warning("Notification database unavailable (SQLite code %s)", code)
        return error_response("Notification data store is unavailable", 503)

    app.logger.exception("Unexpected error: %s", error)
    return error_response("Internal server error", 500)


def check_owner(user_id):
    """Restrict employees and analysts to notifications assigned to them."""
    caller = g.current_user
    if caller["role"] in OWNER_ROLES and user_id != caller["user_id"]:
        deny(caller, "You can only access your own notifications", SERVICE)


def find_notification(value):
    return require_notification_access(repository.get_by_id(notification_id(value)))


def require_notification_access(item):
    """Distinguish visibility and missing resources without revealing other recipients."""
    caller = g.current_user
    if caller["role"] in OWNER_ROLES:
        if item is None or item["user_id"] != caller["user_id"]:
            deny(caller, "You can only access your own notifications", SERVICE)
    if item is None:
        raise ApiError("Notification not found", 404)
    return item


@app.post(BASE_ROUTE)
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def create_notification():
    """Create an unread notification for an existing Service 1 user.

    Implemented by: Youssef Al Hajj Youness
    """
    rejected = rate_limit_response("create")
    if rejected is not None:
        return rejected
    data = get_json_body()
    check_fields(data, required=["user_id", "title", "message", "notification_type", "severity_level"])
    new_id = repository.insert_notification(Notification(**data))
    log_event(g.current_user["user_id"], "Notification created",
              f"Notification {new_id} created for user {data['user_id']}", "Information", SERVICE)
    return success_response("Notification created successfully", repository.get_by_id(new_id), 201)


@app.get(BASE_ROUTE + "/user/<user_id>")
@roles_required(*config.ALL_ROLES, service=SERVICE)
def get_user_notifications(user_id):
    """Return a recipient's notifications, including an empty history.

    Implemented by: Youssef Al Hajj Youness
    """
    user_id = notification_id(user_id, "user id")
    check_owner(user_id)
    if users.get_by_id(user_id) is None:
        raise ApiError("User not found", 404)
    return success_response("Notifications retrieved successfully", repository.get_for_user(user_id))


@app.get(BASE_ROUTE + "/<item_id>")
@roles_required(*config.ALL_ROLES, service=SERVICE)
def get_notification(item_id):
    """Return one permitted notification.

    Implemented by: Youssef Al Hajj Youness
    """
    return success_response("Notification retrieved successfully", find_notification(item_id))


@app.put(BASE_ROUTE + "/<item_id>/read")
@roles_required(config.ROLE_ADMIN, config.ROLE_ANALYST, config.ROLE_USER, service=SERVICE)
def mark_notification_read(item_id):
    """Mark an accessible notification read; repeated calls keep its timestamp.

    Implemented by: Youssef Al Hajj Youness
    """
    caller = g.current_user
    recipient_id = caller["user_id"] if caller["role"] in OWNER_ROLES else None
    item = require_notification_access(repository.mark_read(notification_id(item_id), recipient_id))
    log_event(caller["user_id"], "Notification read",
              f"Notification {item['notification_id']} marked read", "Information", SERVICE)
    return success_response("Notification marked as read", item)


@app.get(BASE_ROUTE + "/search")
@roles_required(config.ROLE_ADMIN, config.ROLE_ANALYST, config.ROLE_AUDITOR, service=SERVICE)
def search_notifications():
    """Filter notifications by recipient, type, severity and/or read status.

    Implemented by: Youssef Al Hajj Youness
    """
    rejected = rate_limit_response("search")
    if rejected is not None:
        return rejected
    filters = read_filters(("user_id", "notification_type", "severity_level", "status"))
    for name in request.args:
        if len(request.args.getlist(name)) != 1 or not request.args[name].strip():
            raise ValidationError(f"{name} must have one nonempty value")
    if "user_id" in filters:
        filters["user_id"] = notification_id(filters["user_id"], "user id")
        check_owner(filters["user_id"])
        if users.get_by_id(filters["user_id"]) is None:
            raise ApiError("User not found", 404)
    for name, options in (("notification_type", NOTIFICATION_TYPES),
                          ("severity_level", SEVERITIES), ("status", STATUSES)):
        if name in filters:
            filters[name] = choice(filters[name], name, options)
    if g.current_user["role"] == config.ROLE_ANALYST:
        filters["user_id"] = g.current_user["user_id"]
    return success_response("Notifications retrieved successfully", repository.search(filters))


@app.delete(BASE_ROUTE + "/<item_id>")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def delete_notification(item_id):
    """Delete a notification as Security Administrator only.

    Implemented by: Youssef Al Hajj Youness
    """
    item = find_notification(item_id)
    repository.delete_notification(item["notification_id"])
    log_event(g.current_user["user_id"], "Notification deleted",
              f"Notification {item['notification_id']} deleted", "Warning", SERVICE)
    return success_response("Notification deleted successfully")


if __name__ == "__main__":
    app.run(port=config.PORTS[SERVICE])
