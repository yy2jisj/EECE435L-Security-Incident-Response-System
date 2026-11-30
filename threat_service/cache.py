"""Process-local cache for the authorized threat catalogue response."""
from threading import Lock
from time import monotonic


class CatalogueCache:
    """Keep one serialized catalogue. A SQLite revision covers every writer."""

    def __init__(self, max_bytes=2 * 1024 * 1024, ttl=60, clock=monotonic):
        self.max_bytes = max_bytes
        self.ttl = ttl
        self.clock = clock
        self.lock = Lock()
        self.key = None
        self.body = None
        self.expires = 0

    def read(self, key, load):
        with self.lock:
            if key == self.key and self.body is not None and self.clock() < self.expires:
                return self.body, "HIT"
            body = load()
            if len(body) > self.max_bytes:
                self.key = self.body = None
                return body, "BYPASS"
            self.key, self.body = key, body
            self.expires = self.clock() + self.ttl
            return body, "MISS"
