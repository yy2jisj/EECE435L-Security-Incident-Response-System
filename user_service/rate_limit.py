"""Rate limiting for Service 1.

Implemented by: Adam Yahya

Sliding-window log in the shared SQLite database (table ``rate_limit_hits``),
so every gunicorn worker sees the same counters. Limits come from
``SERVICE1_RATE_LIMIT_*`` environment variables, read on every request, in the
form ``<requests>/<seconds>``. Limited responses carry ``X-RateLimit-*``
headers, and rejections get 429 with ``Retry-After``.

The client key is ``request.remote_addr``. ``X-Forwarded-For`` is not trusted,
because any client can set it.
"""
import functools
import math
import os
import re
import time

from flask import current_app, g, request

from common.audit import log_event
from common.db import get_connection
from user_service.errors import RetryLaterError

DEFAULT_LIMITS = {
    "login": "10/60",
    "mfa-verify": "10/60",
    "register": "20/60",
    "mfa-setup": "10/60",
    "list-users": "30/60",
}
LIMIT_PATTERN = re.compile(r"^\s*(\d+)\s*/\s*(\d+)\s*$")
CLEANUP_AFTER_SECONDS = 24 * 3600

clock = time.time          # replaced by tests


def is_enabled():
    """True unless SERVICE1_RATE_LIMIT_ENABLED is set to 0/false/off."""
    value = os.environ.get("SERVICE1_RATE_LIMIT_ENABLED", "1").strip().lower()
    return value not in ("0", "false", "off", "no")


def env_name(bucket):
    return "SERVICE1_RATE_LIMIT_" + bucket.upper().replace("-", "_")


def parse_limit(text):
    """Parse ``"10/60"`` into ``(10, 60)``.

    :raises ValueError: if the text is not ``<positive int>/<positive int>``.
    """
    match = LIMIT_PATTERN.match(text or "")
    if not match or int(match[1]) < 1 or int(match[2]) < 1:
        raise ValueError(f"invalid rate limit {text!r}, expected <requests>/<seconds>")
    return int(match[1]), int(match[2])


def get_limit(bucket):
    """Return ``(limit, window_seconds)`` for a bucket from the environment.

    An invalid value falls back to the default and is logged, so a typo in the
    configuration can never switch protection off.
    """
    raw = os.environ.get(env_name(bucket), DEFAULT_LIMITS[bucket])
    try:
        return parse_limit(raw)
    except ValueError:
        current_app.logger.warning("Ignoring %s=%r, using the default %s",
                                   env_name(bucket), raw, DEFAULT_LIMITS[bucket])
        return parse_limit(DEFAULT_LIMITS[bucket])


def hit(bucket, client_key, limit, window, now):
    """Record one request if it fits in the window.

    :return: dict with ``allowed``, ``remaining``, ``reset`` (seconds until the
        oldest counted request leaves the window) and ``first_rejection``.
    """
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM rate_limit_hits WHERE hit_at < ?",
                     (now - CLEANUP_AFTER_SECONDS,))
        conn.execute("DELETE FROM rate_limit_hits WHERE bucket = ? AND client_key = ? "
                     "AND hit_at <= ?", (bucket, client_key, now - window))
        row = conn.execute(
            "SELECT COALESCE(SUM(rejected = 0), 0) AS used, "
            "MIN(CASE WHEN rejected = 0 THEN hit_at END) AS oldest, "
            "COALESCE(MAX(rejected), 0) AS marked "
            "FROM rate_limit_hits WHERE bucket = ? AND client_key = ?",
            (bucket, client_key)).fetchone()
        used, oldest, marked = row["used"], row["oldest"], row["marked"]

        if used < limit:
            conn.execute("INSERT INTO rate_limit_hits (bucket, client_key, hit_at) "
                         "VALUES (?, ?, ?)", (bucket, client_key, now))
            oldest = now if oldest is None else oldest
            return {"allowed": True, "remaining": limit - used - 1,
                    "reset": max(1, math.ceil(oldest + window - now)),
                    "first_rejection": False}

        if not marked:
            conn.execute("INSERT INTO rate_limit_hits (bucket, client_key, hit_at, rejected) "
                         "VALUES (?, ?, ?, 1)", (bucket, client_key, now))
        return {"allowed": False, "remaining": 0,
                "reset": max(1, math.ceil(oldest + window - now)),
                "first_rejection": not marked}


def rate_limited(bucket, service="users"):
    """Decorator: apply the bucket's limit before the view runs.

    The check happens before the body is parsed, so malformed or wrong
    attempts count too.
    """
    if bucket not in DEFAULT_LIMITS:
        raise KeyError(f"unknown rate-limit bucket {bucket!r}")

    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if is_enabled():
                check(bucket, service)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def check(bucket, service="users"):
    """Count this request against ``bucket``; raise 429 when over the limit."""
    limit, window = get_limit(bucket)
    client_key = request.remote_addr or "unknown"
    result = hit(bucket, client_key, limit, window, clock())
    g.rate_limit = {"limit": limit, "remaining": result["remaining"],
                    "reset": result["reset"]}
    if result["allowed"]:
        return

    current_app.logger.warning("Rate limit exceeded: bucket=%s client=%s limit=%d/%ds",
                               bucket, client_key, limit, window)
    if result["first_rejection"]:
        log_event(None, "Rate limit exceeded",
                  f"Client {client_key} exceeded {limit} requests per {window} s "
                  f"on '{bucket}'", "Warning", service)
    raise RetryLaterError(
        f"Too many requests. The limit for this endpoint is {limit} per {window} "
        f"seconds; try again in {result['reset']} seconds", 429, result["reset"])


def add_headers(response):
    """after_request hook: expose the limit state on limited endpoints."""
    state = g.get("rate_limit")
    if state:
        response.headers["X-RateLimit-Limit"] = str(state["limit"])
        response.headers["X-RateLimit-Remaining"] = str(state["remaining"])
        response.headers["X-RateLimit-Reset"] = str(state["reset"])
    return response
