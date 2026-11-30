"""Bounded, per-identity request quotas for the S8 HTTP endpoints."""

from collections import OrderedDict
from dataclasses import dataclass
from math import ceil
from threading import Lock
from time import monotonic

from flask import current_app, g

from common.errors import error_response

LIMITERS_KEY = "notification_rate_limiters"


@dataclass(slots=True)
class Window:
    expires_at: float
    used: int = 1


class FixedWindowLimiter:
    """Use a rolling start time with a fixed allowance for each tracked identity."""

    def __init__(self, limit, window_seconds, max_users, *, clock=monotonic):
        self._limit = limit
        self._window_seconds = window_seconds
        self._max_users = max_users
        self._clock = clock
        self._windows = OrderedDict()
        self._lock = Lock()

    def check(self, user_id):
        """Spend one request or return the number of seconds until a retry."""
        with self._lock:
            now = self._clock()
            # Windows enter in expiry order because the clock is monotonic
            # and every identity in this limiter has the same window length.
            while self._windows:
                earliest = next(iter(self._windows.values()))
                if earliest.expires_at > now:
                    break
                self._windows.popitem(last=False)

            window = self._windows.get(user_id)
            if window is not None:
                if window.used >= self._limit:
                    return ceil(window.expires_at - now)
                window.used += 1
            elif len(self._windows) >= self._max_users:
                # Fail closed for a new identity until a slot expires. Evicting
                # an active window would let one identity reset another's quota.
                earliest = next(iter(self._windows.values()))
                return ceil(earliest.expires_at - now)
            else:
                self._windows[user_id] = Window(now + self._window_seconds)
        return None


def _positive_env_int(env, name, default, maximum):
    value = env.get(name, str(default))
    if value.isascii() and value.isdecimal() and len(value) <= len(str(maximum)):
        parsed = int(value)
        if 1 <= parsed <= maximum:
            return parsed
    raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def configured_limits(env, *, clock=monotonic):
    """Validate startup configuration and create independent operation quotas."""
    max_users = _positive_env_int(env, "NOTIFICATION_RATE_MAX_USERS", 4096, 65536)
    limits = {}
    for operation, default_limit in (("create", 30), ("search", 60)):
        prefix = f"NOTIFICATION_{operation.upper()}"
        limit = _positive_env_int(env, f"{prefix}_LIMIT", default_limit, 100000)
        seconds = _positive_env_int(env, f"{prefix}_WINDOW_SECONDS", 60, 3600)
        limits[operation] = FixedWindowLimiter(limit, seconds, max_users, clock=clock)
    return limits


def rate_limit_response(operation):
    """Check the authenticated account after role authorization."""
    limiter = current_app.extensions[LIMITERS_KEY][operation]
    retry_after = limiter.check(g.current_user["user_id"])
    if retry_after is None:
        return None
    response, status = error_response("Notification request limit exceeded", 429)
    response.headers["Retry-After"] = str(retry_after)
    return response, status
