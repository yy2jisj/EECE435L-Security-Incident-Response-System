"""HTTP error handling for Service 1.

Implemented by: Adam Yahya

Errors leave the service as a JSON object with ``status`` and ``message``.
Server errors (500, 503) also carry an ``error_id`` that matches the entry in
the service log, so clients never see a traceback.
"""
import sqlite3
import uuid

from flask import jsonify, request

from common.errors import ApiError

# sqlite3.OperationalError messages that mean "the database is not available
# right now" rather than "the code has a bug" (for example a wrong column name,
# which must stay a 500).
DATABASE_UNAVAILABLE = (
    "unable to open database file",
    "database is locked",
    "disk i/o error",
    "database or disk is full",
    "readonly database",
)
RETRY_AFTER_SECONDS = 30


class RetryLaterError(ApiError):
    """An ApiError that tells the client when it may try again (429 or 503).

    :param message: text shown to the client.
    :param status_code: 429 or 503.
    :param retry_after: seconds the client should wait, sent as ``Retry-After``.
    """

    def __init__(self, message, status_code, retry_after):
        super().__init__(message, status_code)
        self.retry_after = max(1, int(retry_after))


def new_error_id():
    """Return a short random id that links a client error to a log entry."""
    return uuid.uuid4().hex[:12]


def is_database_unavailable(error):
    """True if a sqlite3.OperationalError means the database is unavailable."""
    text = str(error).lower()
    return any(marker in text for marker in DATABASE_UNAVAILABLE)


def register_service1_error_handlers(app):
    """Attach Service 1's error handlers to its Flask app.

    Call this after ``common.errors.register_error_handlers``. The shared
    HTTPException handler (404, 405, 413 ...) is kept.

    :param app: the Service 1 Flask application.
    """

    @app.errorhandler(ApiError)
    def handle_api_error(error):
        response = jsonify({"status": "error", "message": error.message})
        if error.status_code == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="service1"'
        retry_after = getattr(error, "retry_after", None)
        if retry_after:
            response.headers["Retry-After"] = str(retry_after)
        return response, error.status_code

    @app.errorhandler(sqlite3.OperationalError)
    def handle_database_error(error):
        if not is_database_unavailable(error):
            return handle_unexpected_error(error)
        error_id = new_error_id()
        app.logger.error("Database unavailable [error_id=%s] %s %s: %s",
                         error_id, request.method, request.path, error)
        response = jsonify({
            "status": "error",
            "message": "The user database is temporarily unavailable. "
                       "Please try again shortly.",
            "error_id": error_id,
        })
        response.headers["Retry-After"] = str(RETRY_AFTER_SECONDS)
        return response, 503

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        error_id = new_error_id()
        app.logger.error("Unhandled error [error_id=%s] %s %s",
                         error_id, request.method, request.path, exc_info=error)
        return jsonify({
            "status": "error",
            "message": "Internal server error. The problem was logged; quote "
                       "the error_id if you report it.",
            "error_id": error_id,
        }), 500
