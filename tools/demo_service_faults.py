"""Serve controlled S4-S6 dependency failures on loopback for the Postman collection."""
import argparse
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from werkzeug.exceptions import NotFound
from werkzeug.serving import run_simple

from common import config
from log_service.app import app as logs
from report_service.app import app as reports
from threat_service.app import app as threats


def dispatch(environ, start_response):
    prefix = environ["PATH_INFO"].split("/")[:3]
    apps = {"threats": threats, "logs": logs, "reports": reports}
    if len(prefix) == 3 and prefix[1] == "leen-abdallah" and prefix[2] in apps:
        return apps[prefix[2]](environ, start_response)
    return NotFound()(environ, start_response)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("status", type=int, choices=(500, 503))
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if not os.environ.get("SECRET_KEY"):
        parser.error("Set SECRET_KEY to the signing key of the disposable demonstration.")
    with TemporaryDirectory() as scratch:
        # An empty DB lacks the users table (500). An absent parent prevents opening it (503).
        parent = Path(scratch) if args.status == 500 else Path(scratch) / "missing"
        config.DB_PATH = str(parent / "fixture.db")
        run_simple("127.0.0.1", args.port, dispatch)
