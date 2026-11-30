"""Run S9, S1 and S3 with disposable Docker, SQLite and Postman fixtures."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

import requests
from werkzeug.serving import make_server

from common import config
from common.db import get_connection, init_schema
from playbook_service import repository
from playbook_service.app import BASE_ROUTE, app

COLLECTION = Path("postman/Security Incident System.postman_collection.json")
IMAGE = "eece435l-s9-sprint2:local"
S3_IMAGE = "eece435l-s9-s3-integration:local"
S1_LOGIN = "/users/login/AdamYahya"
S1_REGISTER = "/users/register/AdamYahya"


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
    env_file.write_text(json.dumps({"name": "S9 disposable fixture", "values": [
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




def execute_in_db(name, code):
    return docker("exec", name, "python", "-c", code)


def register_fixtures(s1, password):
    def login(username):
        return api("POST", s1 + S1_LOGIN, 200,
                   payload={"username": username, "password": password})["data"]["token"]

    variables = {"s9_admin_token": login("admin")}
    roles = {"analyst": config.ROLE_ANALYST, "other_analyst": config.ROLE_ANALYST,
             "employee": config.ROLE_USER, "auditor": config.ROLE_AUDITOR}
    for key, role in roles.items():
        name = key.replace("_", "")
        user = api("POST", s1 + S1_REGISTER, 201, token=variables["s9_admin_token"],
                   payload={"username": name, "password": password, "role": role,
                            "full_name": f"Sample {name}", "email": f"{name}@example.test",
                            "department": "Security"})["data"]
        variables[f"s9_{key}_id"] = user["user_id"]
        variables[f"s9_{key}_token"] = login(name)
    return variables


def run_fault(mode, channel):
    db = channel.parent / ("missing-dir/unavailable.db" if mode == "outage" else "fault.db")
    with patch.object(config, "DB_PATH", str(db)):
        if mode == "controlled":
            init_schema()
            with get_connection() as conn:
                conn.execute("INSERT INTO users (user_id,full_name,username,email,password_hash,department,role) "
                             "VALUES (1,'Fixture admin','admin','admin@example.test','unused','Security',?)",
                             (config.ROLE_ADMIN,))

            def unexpected_failure():
                raise RuntimeError("Controlled S9 test-only repository failure")

            repository.get_all = unexpected_failure
        with make_server("127.0.0.1", 0, app) as server:
            channel.write_text(str(server.server_port), encoding="ascii")
            server.serve_forever()


@contextmanager
def fault_server(mode, scratch, log):
    channel = scratch / (mode + "-port.txt")
    with log.open("w+", encoding="utf-8") as stream:
        child = subprocess.Popen([sys.executable, __file__, "--fault", mode, str(channel)],
                                 stdout=stream, stderr=stream)
        try:
            wait_for(lambda: channel.exists() or child.poll() is not None, True)
            if child.poll() is not None:
                raise RuntimeError(f"The disposable fault process exited with code {child.returncode}")
            yield "http://127.0.0.1:" + channel.read_text(encoding="ascii")
        finally:
            child.terminate()
            child.wait(timeout=10)


def verify_deployment(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    prefix = "eece-s9-" + secrets.token_hex(3)
    s1_name, s3_name, s9_name, network, volume = (
        f"{prefix}-{part}" for part in ("s1", "s3", "s9", "net", "db")
    )
    password = "S9fixture1!" + secrets.token_hex(12)
    with ExitStack() as cleanup, patch.dict(os.environ, {
        "SECRET_KEY": secrets.token_hex(24), "ADMIN_PASSWORD": password,
    }):
        scratch = Path(cleanup.enter_context(TemporaryDirectory(prefix="eece-s9-postman-")))
        env_file = scratch / "environment.json"
        docker("image", "inspect", "--format", "image={{.Id}} user={{.Config.User}} ports={{json .Config.ExposedPorts}}", IMAGE)
        docker("network", "create", network)
        cleanup.callback(docker, "network", "rm", network)
        docker("volume", "create", volume)
        cleanup.callback(docker, "volume", "rm", volume)
        mount = ("--mount", f"type=volume,source={volume},target=/data")
        docker("run", "--rm", *mount, "-e", "ADMIN_PASSWORD", "-e", "SECRET_KEY", IMAGE,
               "python", "-m", "database.init_db")

        def start(name, service, service_port, image, *options, command=()):
            docker("run", "-d", "--name", name, "--network", network, "--network-alias", service,
                   "-p", f"127.0.0.1::{service_port}", *mount, "-e", "SECRET_KEY", *options, image, *command)
            cleanup.callback(docker, "rm", "-f", name)

        start(s1_name, "users", 5001, IMAGE, "--no-healthcheck",
              command=("waitress-serve", "--listen=0.0.0.0:5001", "user_service.app:app"))
        start(s3_name, "incidents", 5003, S3_IMAGE, "-e", "USERS_SERVICE_URL=http://users:5001")
        start(s9_name, "playbooks", 5009, IMAGE, "-e", "INCIDENTS_SERVICE_URL=http://incidents:5003")
        wait_for_health(s3_name)
        wait_for_health(s9_name)
        s1, s3, s9 = port(s1_name, 5001), port(s3_name, 5003), port(s9_name, 5009)
        wait_for(lambda: requests.options(s1 + S1_LOGIN, timeout=2).status_code, 200)
        docker("ps", "--filter", f"name={prefix}", "--format", "{{.Names}} | {{.Status}} | {{.Ports}}")
        docker("inspect", "--format", "{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{end}}", s9_name)

        variables = register_fixtures(s1, password)
        variables.update(s9_base_url=s9, s9_incident_base_url=s3)
        employee_id = int(variables["s9_employee_id"])
        variables["s9_asset_id"] = execute_in_db(s9_name, "from common.db import execute; "
            "print(execute(\"INSERT INTO assets (asset_name,asset_type,ip_address,department,owner_id,"
            f"criticality_level) VALUES ('Demo server','Server','192.0.2.30','Security',{employee_id},'High')\"))")
        admin, analyst = variables["s9_admin_token"], variables["s9_analyst_token"]

        def run(folder):
            postman_run(args.postman, env_file, variables, output, folder)

        run("01 S9 Playbook Lifecycle")
        deletion = execute_in_db(s9_name, "from common.db import fetch_one, fetch_all; "
            "print(fetch_one('SELECT count(*) AS active_actions FROM response_actions')); "
            "print([row['status'] for row in fetch_all('SELECT status FROM response_action_history ORDER BY history_id')])")
        assert deletion.splitlines() == ["{'active_actions': 0}", "['Pending', 'Pending', 'In Progress', 'Completed']"]
        print("The deleted playbook left four history rows and no live response actions.")

        run("02 S9 Response Recommendations")
        primary_id, favorite = execute_in_db(s9_name, "from common.db import fetch_one; "
            "print(fetch_one(\"SELECT incident_id FROM incidents WHERE title='S9 Demo Malware'\")['incident_id']); "
            "print(fetch_one(\"SELECT playbook_id FROM playbooks WHERE playbook_name='High malware playbook'\")['playbook_id'])"
            ).splitlines()
        variables["s9_primary_id"] = primary_id
        rec_path = f"{BASE_ROUTE}/recommendations/{primary_id}"
        persistent_path = f"{BASE_ROUTE}/{favorite}"
        persistent_action = api("POST", s9 + persistent_path + "/actions", 201, token=analyst,
                                payload={"step_number": 1, "action_description": "Document the affected systems"})["data"]

        def fingerprint():
            return execute_in_db(s9_name, "from common.db import fetch_all; import hashlib, json; "
                "tables=('incidents','playbooks','response_actions','response_action_history','notifications','logs'); "
                "state=[fetch_all(f'SELECT * FROM {table} ORDER BY 1') for table in tables]; "
                "print(hashlib.sha256(json.dumps(state,sort_keys=True).encode()).hexdigest())")

        before = fingerprint()
        first = api("GET", s9 + rec_path, 200, token=analyst)["data"]
        second = api("GET", s9 + rec_path, 200, token=analyst)["data"]
        assert first == second and fingerprint() == before
        print("Repeat recommendation bodies and database fingerprints match. No incident, playbook, action, history, notification or audit row changed.")

        for folder, mode in (("03 S9 Controlled Server Error", "controlled"), ("04 S9 Database Outage", "outage")):
            with fault_server(mode, scratch, output / f"fault-{mode}.txt") as url:
                variables["s9_fault_base_url"] = url
                run(folder)

        docker("stop", "--timeout", "5", s3_name)
        run("05 S9 Incident Service Outage")
        docker("start", s3_name)
        wait_for_health(s3_name)
        assert api("GET", s9 + rec_path, 200, token=analyst)["data"] == first
        print("Recommendation recovered after S3 restart.")
        docker("stop", "--timeout", "5", s9_name)
        assert docker("inspect", "--format", "{{.State.Status}}", s9_name) == "exited"
        docker("start", s9_name)
        wait_for_health(s9_name)
        s9 = port(s9_name, 5009)
        playbook = api("GET", s9 + persistent_path, 200, token=admin)["data"]
        assert playbook["response_actions"] == [persistent_action]
        assert playbook["action_history"][0]["action_id"] == persistent_action["action_id"]
        assert api("GET", s9 + rec_path, 200, token=analyst)["data"] == first
        print("S9 restart preserved the playbook, response action, action history and recommendation result.")
        docker("logs", "--tail", "12", s9_name)
        docker("logs", "--tail", "12", s3_name)

    print("S9 Docker, S1 authentication, S3 integration and all five Postman stages passed.")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--fault":
        run_fault(sys.argv[2], Path(sys.argv[3]))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postman", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    verify_deployment(parser.parse_args())


if __name__ == "__main__":
    main()
