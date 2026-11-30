"""Allowlisted runtime events for the log service and an optional Sentry sink."""
import json
import logging
import os
import traceback
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from flask import request

logger = logging.getLogger("log_service.runtime")


def runtime_event(error):
    frames = [
        {"filename": Path(frame.filename).name, "function": frame.name, "lineno": frame.lineno}
        for frame in traceback.extract_tb(error.__traceback__)[-12:]
    ]
    return {
        "event_id": uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "platform": "python",
        "level": "error",
        "environment": os.environ.get("APP_ENV", "development"),
        "tags": {"service": "logs", "endpoint": request.endpoint or "unmatched"},
        "exception": {"values": [{"type": type(error).__name__, "stacktrace": {"frames": frames}}]},
    }


def register_tracking(app):
    """Send only the diagnostic schema above, including when a DSN is configured."""
    client = None
    if os.environ.get("SENTRY_DSN"):
        from sentry_sdk import Client

        client = Client(dsn=os.environ["SENTRY_DSN"], default_integrations=False,
                        auto_enabling_integrations=False, auto_session_tracking=False,
                        send_client_reports=False,
                        before_send=lambda event, hint: {
                            key: event[key] for key in
                            ("event_id", "timestamp", "platform", "level", "environment", "tags", "exception")
                        })

    def capture(error):
        event = runtime_event(error)
        logger.error("%s", json.dumps(event, separators=(",", ":")))
        if client is not None:
            try:
                client.capture_event(event)
            except Exception:
                logger.error("Runtime event delivery failed for %s", event["event_id"])
        return event["event_id"]

    return capture
