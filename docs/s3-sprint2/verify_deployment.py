"""Exercise S3 with real S1, SQLite, Docker and the local Postman CLI."""

import argparse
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
from incident_service.app import BASE_ROUTE, PROBE_ROUTE, app
from incident_service import repository

COLLECTION = Path("postman/Security Incident System.postman_collection.json")


def docker(*args):
    print("$ docker", " ".join(args), flush=True)
    result = subprocess.run(["docker", *args], check=True, capture_output=True, text=True)
    if result.stdout.strip():
        print(result.stdout.strip(), flush=True)
    if result.stderr.strip():
        print(result.stderr.strip(), flush=True)
    return result.stdout.strip()


def wait_for(check, expected, timeout=35):
    deadline = time.monotonic() + timeout
    while True:
        try:
            observed = check()
            if observed == expected:
                print("Observed", observed, flush=True)
                return
        except requests.RequestException as error:
            observed = type(error).__name__
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Expected {expected!r}, observed {observed!r}")
        time.sleep(1)


def api(method, url, expected, *, payload=None, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    response = requests.request(method, url, headers=headers, json=payload, timeout=8)
    print(method, url, "->", response.status_code, flush=True)
    if response.status_code != expected:
        raise RuntimeError(f"{url} returned {response.status_code}, expected {expected}")
    return response.json()


def postman_run(binary, env, output, folder):
    # Local file only. Suppress service-side run reporting and redact any
    # outgoing demo credentials if the runner includes headers in its output.
    command = [str(binary), "collection", "run", str(COLLECTION), "-e", str(env),
               "-i", folder, "--no-report-events", "--disable-unicode",
               "--timeout-request", "9000"]
    print("$ postman", " ".join(command[1:]), flush=True)
    result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=70)
    raw = result.stdout + result.stderr
    for variable in json.loads(env.read_text(encoding="utf-8"))["values"]:
        if variable["key"].endswith("_token"):
            raw = raw.replace(variable["value"], "[REDACTED]")
    log = "$ postman " + subprocess.list2cmdline(command[1:]) + "\n" + raw
    path = output / f"postman-{folder[:2]}.txt"
    path.write_text(log, encoding="utf-8")
    print(raw, flush=True)
    result.check_returncode()


@contextmanager
def fault_server(path, secret):
    def fault():
        raise RuntimeError("Controlled test-only repository fault")

    with patch.object(config, "DB_PATH", str(path)), patch.object(config, "SECRET_KEY", secret):
        init_schema()
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO users (full_name, username, email, password_hash, department, role) "
                "VALUES ('Fixture administrator', 'fixture-admin', 'fixture@example.test', 'unused', "
                "'Security', 'Security Administrator')"
            )
        with patch.object(repository, "get_all", fault):
            server = make_server("127.0.0.1", 0, app, threaded=True)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}"
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postman", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)

    key = secrets.token_hex(24)
    password = "Demo1!" + secrets.token_hex(12)
    name = "eece-s3-demo-" + secrets.token_hex(3)
    s1_name, s3_name, volume, network = (f"{name}-{part}" for part in ("s1", "s3", "db", "net"))
    image = "eece435l-s3-sprint2:local"

    with ExitStack() as cleanup, patch.dict(os.environ, {"SECRET_KEY": key, "ADMIN_PASSWORD": password}):
        disposable = Path(cleanup.enter_context(TemporaryDirectory(prefix="eece-s3-demo-")))
        env_path = disposable / "local.postman_environment.json"
        docker("image", "inspect", "--format", "image={{.Id}} user={{.Config.User}} ports={{json .Config.ExposedPorts}}", image)
        docker("network", "create", network)
        cleanup.callback(docker, "network", "rm", network)
        docker("volume", "create", volume)
        cleanup.callback(docker, "volume", "rm", volume)
        mount = ("--mount", f"type=volume,source={volume},target=/data")
        docker("run", "--rm", *mount, "-e", "ADMIN_PASSWORD", "-e", "SECRET_KEY", image,
               "python", "-m", "database.init_db")
        docker("run", "-d", "--name", s1_name, "--network", network, "--network-alias", "users",
               "--no-healthcheck", "-p", "127.0.0.1::5001", *mount, "-e", "SECRET_KEY", image,
               "waitress-serve", "--listen=0.0.0.0:5001", "user_service.app:app")
        cleanup.callback(docker, "rm", "-f", s1_name)
        docker("run", "-d", "--name", s3_name, "--network", network, "-p", "127.0.0.1::5003",
               *mount, "-e", "SECRET_KEY", "-e", "USERS_SERVICE_URL=http://users:5001", image)
        cleanup.callback(docker, "rm", "-f", s3_name)

        s1 = "http://" + docker("port", s1_name, "5001/tcp")
        s3 = "http://" + docker("port", s3_name, "5003/tcp")
        wait_for(lambda: requests.get(s3 + PROBE_ROUTE + "/ready", timeout=3).status_code, 200)
        probe = lambda: docker("inspect", "--format", "{{.State.Health.Status}}", s3_name)
        wait_for(probe, "healthy")
        docker("ps", "--filter", f"name={name}", "--format", "{{.Names}} | {{.Status}} | {{.Ports}}")
        docker("inspect", "--format", "{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{end}}", s3_name)

        def login(username):
            return api("POST", s1 + "/users/login/AdamYahya", 200,
                       payload={"username": username, "password": password})["data"]["token"]

        admin = login("admin")
        identities = {}
        for username, role in (("analyst", config.ROLE_ANALYST), ("reporter", config.ROLE_USER)):
            data = api("POST", s1 + "/users/register/AdamYahya", 201, token=admin,
                       payload={"username": username, "password": password, "role": role,
                                "full_name": f"Sample {username}", "email": f"{username}@example.test",
                                "department": "Security"})["data"]
            identities[username] = data["user_id"]
        reporter = login("reporter")
        reporter_id = identities["reporter"]
        docker("exec", s3_name, "python", "-c",
               "from common.db import execute; "
               "print(execute(\"INSERT INTO assets (asset_name,asset_type,ip_address,department,owner_id,"
               f"criticality_level) VALUES ('Demo server','Server','192.0.2.30','Security',{reporter_id},'High')\"))")
        incident = api("POST", s3 + BASE_ROUTE, 201, token=reporter,
                       payload={"title": "Persistence check", "description": "Investigate login alerts.",
                                "category": "Access review", "severity_level": "High",
                                "reporter_id": reporter_id, "asset_id": 1})["data"]
        incident_url = s3 + BASE_ROUTE + "/" + str(incident["incident_id"])

        with fault_server(disposable / "fault-fixture.db", key) as fault:
            values = {"s3_sprint_base_url": s3, "s3_sprint_fault_base_url": fault,
                      "admin_token": admin, "reporter_token": reporter, "reporter_id": reporter_id,
                      "analyst_id": identities["analyst"], "asset_id": 1, "incident_id": incident["incident_id"]}
            env_path.write_text(json.dumps({"name": "S3 isolated local demo", "values": [
                {"key": key, "value": str(value), "enabled": True} for key, value in values.items()
            ], "_postman_variable_scope": "environment"}), encoding="utf-8")

            postman_run(args.postman, env_path, output, "01 Normal and HTTP Responses")
            docker("stop", "--timeout", "5", s1_name)
            wait_for(probe, "unhealthy")
            postman_run(args.postman, env_path, output, "02 S1 Outage")
            docker("start", s1_name)
            wait_for(probe, "healthy")
            postman_run(args.postman, env_path, output, "03 S1 Recovery")
            postman_run(args.postman, env_path, output, "04 Controlled Error")

        before = api("GET", incident_url, 200, token=admin)["data"]
        assert before["assigned_analyst_id"] == identities["analyst"]
        incident_id = before["incident_id"]
        state = docker("exec", s3_name, "python", "-c",
                       "from common.db import fetch_one; "
                       f"print(fetch_one(\"SELECT (SELECT count(*) FROM notifications WHERE incident_id={incident_id}) "
                       "AS notifications, (SELECT count(*) FROM logs WHERE action='Incident assigned' "
                       "AND related_service='incidents') AS assignment_audit\"))")
        assert state == "{'notifications': 1, 'assignment_audit': 1}", state

        docker("stop", "--timeout", "5", s3_name)
        assert docker("inspect", "--format", "{{.State.Status}}", s3_name) == "exited"
        docker("start", s3_name)
        wait_for(probe, "healthy")
        restarted = "http://" + docker("port", s3_name, "5003/tcp")
        wait_for(lambda: requests.get(restarted + PROBE_ROUTE + "/ready", timeout=3).status_code, 200)
        restored_url = f"{restarted}{BASE_ROUTE}/{incident_id}"
        assert api("GET", restored_url, 200, token=admin)["data"] == before
        print(f"Persistent incident {incident_id} and assignment verified after stopping and starting S3.")
        docker("logs", "--tail", "12", s3_name)
        docker("logs", "--tail", "12", s1_name)

    print("Isolated deployment and all Postman stages passed.")


if __name__ == "__main__":
    main()
