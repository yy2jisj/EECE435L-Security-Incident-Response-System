"""Run S8, real S1 and real S3 with disposable Docker and Postman fixtures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest.mock import patch

import requests
from werkzeug.serving import make_server

from common import config
from common.db import get_connection, init_schema
from notification_service import repository
from notification_service.app import BASE_ROUTE, app

COLLECTION = Path("postman/Security Incident System.postman_collection.json")
IMAGE = "eece435l-s8-sprint2:local"
S3_IMAGE = "eece435l-s8-s3-integration:local"
S3_ROUTE = "/Youssef-Al-Hajj-Youness/incidents"
WINDOW = 20


def docker(*args):
    print("$ docker", subprocess.list2cmdline(args), flush=True)
    result = subprocess.run(["docker", *args], check=True, capture_output=True, text=True)
    for output in (result.stdout, result.stderr):
        if output.strip():
            print(output.strip(), flush=True)
    return result.stdout.strip()


def port(name, value):
    return "http://" + docker("port", name, f"{value}/tcp")


def wait_for(check, expected):
    deadline = time.monotonic() + 45
    while True:
        try:
            actual = check()
            if actual == expected:
                print("Observed", actual, flush=True)
                return
        except requests.RequestException as error:
            actual = type(error).__name__
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Expected {expected!r}, observed {actual!r}")
        time.sleep(1)


def wait_for_health(name):
    wait_for(lambda: docker("inspect", "--format", "{{.State.Health.Status}}", name), "healthy")


def api(method, url, expected, *, payload=None, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    response = requests.request(method, url, headers=headers, json=payload, timeout=8)
    print(method, url, "->", response.status_code, flush=True)
    if response.status_code != expected:
        raise RuntimeError(f"{url} returned {response.status_code}, expected {expected}")
    return response.json()


def postman_run(binary, env_file, variables, output, folder):
    env_file.write_text(json.dumps({"name": "S8 disposable fixture", "values": [
        {"key": key, "value": str(value), "enabled": True} for key, value in variables.items()
    ], "_postman_variable_scope": "environment"}), encoding="utf-8")
    args = ["collection", "run", str(COLLECTION), "-e", str(env_file), "-i", folder,
            "--no-report-events", "--disable-unicode", "--timeout-request", "9000"]
    command = "$ postman " + subprocess.list2cmdline(args)
    print(command, flush=True)
    result = subprocess.run([str(binary), *args], capture_output=True, encoding="utf-8",
                            errors="replace", timeout=70)
    raw = result.stdout + result.stderr
    for key, value in variables.items():
        if key.endswith("_token"):
            raw = raw.replace(value, "[REDACTED]")
    (output / f"postman-{folder[:2]}.txt").write_text(command + "\n" + raw, encoding="utf-8")
    print(raw, flush=True)
    result.check_returncode()


@contextmanager
def fault_server(root, secret, *, unavailable=False):
    def unexpected_error(_):
        raise RuntimeError("Controlled S8 test-only repository error")

    db = root / "missing-directory" / "unavailable.db" if unavailable else root / "controlled.db"
    with ExitStack() as scope:
        scope.enter_context(patch.object(config, "DB_PATH", str(db)))
        scope.enter_context(patch.object(config, "SECRET_KEY", secret))
        if not unavailable:
            init_schema()
            with get_connection() as conn:
                conn.executemany(
                    "INSERT INTO users (user_id,full_name,username,email,password_hash,department,role) "
                    "VALUES (?,?,?,?,'unused','Security',?)",
                    [(1, "Admin", "fixtureadmin", "admin@example.test", config.ROLE_ADMIN),
                     (3, "Recipient", "fixturerecipient", "recipient@example.test", config.ROLE_USER)],
                )
            scope.enter_context(patch.object(repository, "get_for_user", unexpected_error))
        server = make_server("127.0.0.1", 0, app, threaded=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


def fixtures(s1, password):
    def login(username):
        return api("POST", s1 + "/users/login/AdamYahya", 200,
                   payload={"username": username, "password": password})["data"]["token"]

    tokens = {"admin": login("admin")}
    ids = {}
    roles = {"second_admin": config.ROLE_ADMIN, "recipient": config.ROLE_USER,
             "analyst": config.ROLE_ANALYST}
    for key, role in roles.items():
        name = key.replace("_", "")
        user = api("POST", s1 + "/users/register/AdamYahya", 201, token=tokens["admin"],
                   payload={"username": name, "password": password, "role": role,
                            "full_name": f"Sample {name}", "email": f"{name}@example.test",
                            "department": "Security"})["data"]
        ids[key] = user["user_id"]
        tokens[key] = login(name)
    return ids, tokens


def sample_notification(recipient, title):
    return {"user_id": recipient, "title": title, "message": "Review the sample alert.",
            "notification_type": "Security Alert", "severity_level": "High"}


def concurrent_burst(base, token, recipient):
    def create(_):
        response = requests.post(base + BASE_ROUTE, headers={"Authorization": f"Bearer {token}"},
                                 json=sample_notification(recipient, "Concurrent verification"), timeout=10)
        if response.status_code == 429:
            assert int(response.headers["Retry-After"]) > 0
        return response.status_code

    with ThreadPoolExecutor(max_workers=8) as workers:
        return list(workers.map(create, range(8)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postman", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(24)
    password = "S8demo1!" + secrets.token_hex(12)
    prefix = "eece-s8-demo-" + secrets.token_hex(3)
    s1_name, s3_name, s8_name, alternative, network, volume = (
        f"{prefix}-{part}" for part in ("s1", "s3", "s8", "s8-alt", "net", "db")
    )

    with ExitStack() as cleanup, patch.dict(os.environ, {"SECRET_KEY": secret, "ADMIN_PASSWORD": password}):
        scratch = Path(cleanup.enter_context(TemporaryDirectory(prefix="eece-s8-postman-")))
        env_file = scratch / "environment.json"
        docker("image", "inspect", "--format", "image={{.Id}} user={{.Config.User}} ports={{json .Config.ExposedPorts}}", IMAGE)
        docker("network", "create", network)
        cleanup.callback(docker, "network", "rm", network)
        docker("volume", "create", volume)
        cleanup.callback(docker, "volume", "rm", volume)
        mount = ("--mount", f"type=volume,source={volume},target=/data")
        docker("run", "--rm", *mount, "-e", "ADMIN_PASSWORD", "-e", "SECRET_KEY", IMAGE,
               "python", "-m", "database.init_db")
        docker("run", "-d", "--name", s1_name, "--network", network, "--network-alias", "users",
               "--no-healthcheck", "-p", "127.0.0.1::5001", *mount, "-e", "SECRET_KEY", IMAGE,
               "waitress-serve", "--listen=0.0.0.0:5001", "user_service.app:app")
        cleanup.callback(docker, "rm", "-f", s1_name)
        docker("run", "-d", "--name", s3_name, "--network", network, "-p", "127.0.0.1::5003",
               *mount, "-e", "SECRET_KEY", "-e", "USERS_SERVICE_URL=http://users:5001", S3_IMAGE)
        cleanup.callback(docker, "rm", "-f", s3_name)

        def start_s8(name, limit):
            docker("run", "-d", "--name", name, "--network", network, "-p", "127.0.0.1::5008",
                   *mount, "-e", "SECRET_KEY", "-e", f"NOTIFICATION_CREATE_LIMIT={limit}",
                   "-e", "NOTIFICATION_SEARCH_LIMIT=3", "-e", f"NOTIFICATION_CREATE_WINDOW_SECONDS={WINDOW}",
                   "-e", f"NOTIFICATION_SEARCH_WINDOW_SECONDS={WINDOW}", IMAGE)
            cleanup.callback(docker, "rm", "-f", name)
            wait_for_health(name)
            return port(name, 5008)

        s8 = start_s8(s8_name, 2)
        wait_for_health(s3_name)
        s1, s3 = port(s1_name, 5001), port(s3_name, 5003)
        docker("ps", "--filter", f"name={prefix}", "--format", "{{.Names}} | {{.Status}} | {{.Ports}}")
        docker("inspect", "--format", "{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{end}}", s8_name)
        ids, tokens = fixtures(s1, password)
        assert ids["recipient"] == 3
        admin = tokens["admin"]
        recipient = ids["recipient"]
        variables = {"s8_sprint_base_url": s8, **{f"s8_{key}_id": val for key, val in ids.items()},
                     **{f"s8_{key}_token": val for key, val in tokens.items()}}

        def run(folder):
            postman_run(args.postman, env_file, variables, output, folder)

        def notification_count():
            return int(docker("exec", s8_name, "python", "-c",
                              "from common.db import fetch_one; "
                              "print(fetch_one('SELECT count(*) AS total FROM notifications')['total'])"))

        run("01 S8 Operations and HTTP Errors")
        print(f"Waiting {WINDOW} seconds for the initial operation windows to expire.")
        time.sleep(WINDOW + 0.1)
        before = notification_count()
        run("02 S8 Burst and Isolation")
        after = notification_count()
        assert after == before + 3
        print(f"Burst notification count {before} -> {after}. Only the three admitted creates wrote data.")
        api("POST", s8 + BASE_ROUTE, 429, token=admin,
            payload=sample_notification(recipient, "Rejected verification"))

        docker("exec", s8_name, "python", "-c",
               "from common.db import execute; "
               "print(execute(\"INSERT INTO assets (asset_name,asset_type,ip_address,department,owner_id,"
               f"criticality_level) VALUES ('Demo server','Server','192.0.2.30','Security',{recipient},'High')\"))")
        incident = api("POST", s3 + S3_ROUTE, 201, token=tokens["recipient"],
                       payload={"title": "S8 integration incident", "description": "Review sample alert.",
                                "category": "Access", "severity_level": "High", "reporter_id": recipient,
                                "asset_id": 1})["data"]
        incident_id, analyst = incident["incident_id"], ids["analyst"]
        assigned = api("PUT", f"{s3}{S3_ROUTE}/{incident_id}/assign", 200, token=admin,
                       payload={"analyst_id": analyst})["data"]
        assert assigned["assigned_analyst_id"] == analyst
        history = api("GET", f"{s8}{BASE_ROUTE}/user/{analyst}", 200, token=tokens["analyst"])["data"]
        assert len(history) == 1 and history[0]["notification_type"] == "Incident Assignment"
        assert notification_count() == after + 1
        state = docker("exec", s8_name, "python", "-c", "from common.db import fetch_one; "
                       f"print(fetch_one(\"SELECT (SELECT count(*) FROM notifications WHERE incident_id={incident_id}) "
                       "AS notices, (SELECT count(*) FROM logs WHERE action='Incident assigned' "
                       "AND related_service='incidents') AS assignment_audit\"))")
        assert state == "{'notices': 1, 'assignment_audit': 1}"
        persistent = history[0]
        print(f"Real S3 assignment created notification {persistent['notification_id']} while S8 HTTP create was throttled.")

        print(f"Waiting {WINDOW} seconds on the same running container before retrying.")
        time.sleep(WINDOW + 0.1)
        run("03 S8 Recovered")
        variables["s8_sprint_base_url"] = start_s8(alternative, 1)
        run("04 S8 Changed Limit")

        for folder, unavailable in (("05 S8 Controlled Server Error", False), ("06 S8 Database Outage", True)):
            with fault_server(scratch, secret, unavailable=unavailable) as base:
                variables["s8_sprint_fault_base_url"] = base
                run(folder)

        docker("stop", "--timeout", "5", s8_name)
        assert docker("inspect", "--format", "{{.State.Status}}", s8_name) == "exited"
        docker("start", s8_name)
        wait_for_health(s8_name)
        restarted = port(s8_name, 5008)
        detail = f"{restarted}{BASE_ROUTE}/{persistent['notification_id']}"
        assert api("GET", detail, 200, token=tokens["analyst"])["data"] == persistent
        print("The S3-assignment notification persisted after S8 stop/start.")
        before = notification_count()
        observed = concurrent_burst(restarted, admin, recipient)
        assert observed.count(201) == 2 and observed.count(429) == 6
        assert notification_count() == before + 2
        print(f"Eight concurrent Docker HTTP creates: {observed.count(201)} accepted, {observed.count(429)} throttled.")
        docker("logs", "--tail", "8", s8_name)
        docker("logs", "--tail", "8", s3_name)

    print("Isolated Docker, S1 authentication, S3 integration and all S8 Postman stages passed.")


if __name__ == "__main__":
    main()
