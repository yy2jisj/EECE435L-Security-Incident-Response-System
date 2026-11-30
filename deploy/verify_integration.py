"""Exercise the full Compose stack on a fresh disposable project and volume."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

import requests

ROOT = Path(__file__).resolve().parents[1]
PORTS = dict(zip(("users", "assets", "incidents", "threats", "logs", "reports",
                  "vulnerabilities", "notifications", "playbooks"), range(5001, 5010)))
USERS = "/users"
ASSETS = "/assets/AdamYahya"
INCIDENTS = "/Youssef-Al-Hajj-Youness/incidents"
THREATS = "/leen-abdallah/threats"
LOGS = "/leen-abdallah/logs"
REPORTS = "/leen-abdallah/reports"
VULNERABILITIES = "/vulnerabilities"
NOTIFICATIONS = "/Youssef-Al-Hajj-Youness/notifications"
PLAYBOOKS = "/Youssef-Al-Hajj-Youness/playbooks"
READY = INCIDENTS + "/health/ready"
LIVE = INCIDENTS + "/health/live"
WINDOW = 20


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def redact(value):
    if isinstance(value, dict):
        return {key: "[redacted]" if key in {"token", "password"} else redact(item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class Stack:
    def __init__(self, scratch):
        self.name = "eeceint-verify-" + secrets.token_hex(6)
        self.volume = self.name + "_sqlite"
        self.network = self.name + "_backend"
        self.password = "Fixture1!" + secrets.token_hex(16)
        self.env_file = scratch / "compose.env"
        settings = {
            "SECRET_KEY": secrets.token_hex(32),
            "ADMIN_PASSWORD": self.password,
            "EECE_DB_PATH": "/data/security_incident.db",
            "NOTIFICATION_CREATE_LIMIT": "2",
            "NOTIFICATION_CREATE_WINDOW_SECONDS": str(WINDOW),
            "NOTIFICATION_SEARCH_LIMIT": "60",
            "NOTIFICATION_SEARCH_WINDOW_SECONDS": "60",
            "NOTIFICATION_RATE_MAX_USERS": "4096",
            **{f"EECE_{service.upper()}_HOST_PORT": "0" for service in PORTS},
            **{f"{service.upper()}_SERVICE_URL": f"http://{service}:{port}"
               for service, port in PORTS.items()},
        }
        self.env_file.write_text("".join(f"{key}={value}\n" for key, value in settings.items()),
                                 encoding="ascii")
        # Host environment variables take precedence over --env-file.
        # Keep Docker's connection settings and make the fixture deterministic.
        self.env = {key: value for key, value in os.environ.items()
                    if key.upper() not in settings and not key.upper().startswith("COMPOSE_")}
        self.prefix = ("compose", "-p", self.name, "-f", "compose.yaml",
                       "--env-file", str(self.env_file))
        self.urls = {}
        self.session = requests.Session()
        self.session.trust_env = False

    def docker(self, *args, echo=True, check=True):
        if echo:
            print("$ docker", subprocess.list2cmdline(args), flush=True)
        result = subprocess.run(["docker", *args], cwd=ROOT, env=self.env, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=480)
        if echo or result.returncode and check:
            for output in (result.stdout, result.stderr):
                if output.strip():
                    print(output.rstrip(), flush=True)
        if check:
            result.check_returncode()
        return result.stdout.strip()

    def compose(self, *args, **kwargs):
        return self.docker(*self.prefix, *args, **kwargs)

    def ensure_disposable(self):
        for record in (
            self.docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={self.name}", echo=False),
            self.docker("volume", "ls", "-q", "--filter", f"name=^{self.volume}$", echo=False),
            self.docker("network", "ls", "-q", "--filter", f"name=^{self.network}$", echo=False),
        ):
            require(not record, "The generated verification project is already in use.")

    def states(self):
        raw = self.compose("ps", "--all", "--format", "json", echo=False)
        rows = json.loads(raw) if raw.startswith("[") else [json.loads(line) for line in raw.splitlines()]
        return {row["Service"]: row for row in rows}

    def wait_for(self, service, *, timeout=65):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            health = self.states().get(service, {}).get("Health")
            if health == "healthy":
                self.refresh_ports(service)
                print(f"{service} is healthy again", flush=True)
                return
            time.sleep(1)
        raise RuntimeError(f"{service} did not recover to healthy.")

    def refresh_ports(self, *services):
        for service in services:
            address = self.compose("port", service, str(PORTS[service]))
            require(re.fullmatch(r"127\.0\.0\.1:[1-9]\d*", address),
                    f"{service} did not publish a single loopback port: {address}")
            self.urls[service] = "http://" + address

    def inspect_startup(self):
        self.compose("ps", "--all")
        running = self.states()
        require(set(running) == {*PORTS, "db-init"}, "The stack is missing services.")
        require(running["db-init"]["State"] == "exited" and running["db-init"]["ExitCode"] == 0,
                "SQLite initialization did not exit successfully.")
        for service in PORTS:
            state = running[service]
            require(state["State"] == "running" and state["Health"] == "healthy",
                    f"{service} was not running and healthy.")
            details = self.docker("inspect", "--format",
                                  "{{.Name}} uid={{.Config.User}} mounts={{range .Mounts}}{{.Name}}:{{.Destination}} {{end}}",
                                  state["ID"])
            require("uid=10001:10001" in details and f"{self.volume}:/data" in details,
                    f"{service} missed the shared volume or runtime UID.")
        self.refresh_ports(*PORTS)
        require(len(set(self.urls.values())) == len(PORTS), "Host ports are not distinct.")
        member_names = self.docker("network", "inspect", "--format",
                                   "{{range .Containers}}{{println .Name}}{{end}}", self.network)
        for service in PORTS:
            require(running[service]["Name"] in member_names, f"{service} is missing from backend.")
        self.docker("volume", "inspect", "--format", "{{.Name}} {{.Driver}} {{.Scope}}", self.volume)
        self.compose("exec", "-T", "reports", "python", "-c",
                     "import socket; "
                     "print({host: socket.gethostbyname(host) for host in "
                     "('users', 'assets', 'incidents', 'threats', 'logs', 'vulnerabilities')})")
        self.compose("exec", "-T", "playbooks", "python", "-c",
                     "import sqlite3, socket; "
                     "print('incidents='+socket.gethostbyname('incidents'), 'SQLite', sqlite3.sqlite_version); "
                     "assert sqlite3.sqlite_version_info >= (3, 35)")
        self.compose("logs", "--no-color", "db-init")

    def request(self, method, service, path, status, *, token=None, body=None, params=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        url = self.urls[service] + path
        response = self.session.request(method, url, headers=headers, json=body, params=params,
                                        timeout=(3, 20), allow_redirects=False)
        payload = response.json()
        print(f"{method} {response.url} -> HTTP {response.status_code}", flush=True)
        if body is not None:
            print("  Input " + json.dumps(redact(body), ensure_ascii=False), flush=True)
        if "Retry-After" in response.headers:
            print(f"  Retry-After {response.headers['Retry-After']}", flush=True)
        proof = json.dumps(redact(payload), ensure_ascii=False)
        print("  Response " + (proof if len(proof) <= 2200 else proof[:2180] + "... [excerpt]"), flush=True)
        require(response.status_code == status,
                f"{method} {service}{path}: expected {status}, got {response.status_code}")
        require(payload["status"] == ("success" if status < 400 else "error"),
                f"{service} returned an unexpected response envelope.")
        return payload.get("data"), response

    def get(self, service, path, status=200, **kwargs):
        return self.request("GET", service, path, status, **kwargs)[0]

    def write(self, method, service, path, body, status, **kwargs):
        return self.request(method, service, path, status, body=body, **kwargs)[0]

    def fingerprint(self):
        output = self.compose("exec", "-T", "playbooks", "python", "-c",
                              "import hashlib, json; from common.db import get_connection; "
                              "get = get_connection(); db = get.__enter__(); "
                              "db.execute('BEGIN'); "
                              "tables = ('users','assets','incidents','threats','logs','vulnerabilities',"
                              "'notifications','playbooks','response_actions','response_action_history'); "
                              "rows = [[dict(row) for row in db.execute(f'SELECT * FROM {name} ORDER BY 1')] "
                              "for name in tables]; print(hashlib.sha256(json.dumps(rows,sort_keys=True)"
                              ".encode()).hexdigest()); get.__exit__(None, None, None)")
        require(re.fullmatch("[0-9a-f]{64}", output), "Invalid SQLite state fingerprint.")
        return output

    def integrity(self):
        self.compose("exec", "-T", "playbooks", "python", "-c",
                     "from common.db import get_connection; "
                     "get = get_connection(); db = get.__enter__(); "
                     "wal = db.execute('PRAGMA journal_mode').fetchone()[0]; "
                     "check = db.execute('PRAGMA quick_check').fetchone()[0]; "
                     "violations = db.execute('PRAGMA foreign_key_check').fetchall(); "
                     "print(f'journal_mode={wal}, quick_check={check}, foreign_key_violations={len(violations)}'); "
                     "assert wal == 'wal' and check == 'ok' and not violations; "
                     "get.__exit__(None, None, None)")

    def remove_disposable_volume(self):
        owner = self.docker("volume", "inspect", "--format",
                            '{{index .Labels "com.docker.compose.project"}}',
                            self.volume, echo=False, check=False)
        if owner:
            require(owner == self.name, "Refusing to remove a volume outside this verification project.")
            self.docker("volume", "rm", self.volume)


@dataclass
class Record:
    service: str
    path: str
    token: str
    data: dict

    def verify(self, stack):
        require(stack.get(self.service, self.path, token=self.token) == self.data,
                f"{self.service}{self.path} changed unexpectedly.")


def login(stack, username):
    result = stack.write("POST", "users", USERS + "/login/AdamYahya",
                         {"username": username, "password": stack.password}, 200)
    return result["user"]["user_id"], result["token"]


def register_users(stack):
    _, admin = login(stack, "admin")
    for username, role in (("analyst", "Security Analyst"), ("backupanalyst", "Security Analyst"),
                           ("otheradmin", "Security Administrator"), ("reporter", "Regular User")):
        stack.write("POST", "users", USERS + "/register/AdamYahya", {
            "username": username, "password": stack.password, "role": role,
            "full_name": f"Fixture {username}", "email": f"{username}@example.test",
            "department": "Security",
        }, 201, token=admin)
    return admin, {name: login(stack, name) for name in ("analyst", "backupanalyst", "otheradmin", "reporter")}


def establish_incident(stack, admin, accounts):
    reporter, reporter_token = accounts["reporter"]
    asset = stack.write("POST", "assets", ASSETS, {
        "asset_name": "Compose lab server", "asset_type": "Server", "ip_address": "192.0.2.35",
        "department": "Security", "owner_id": reporter, "criticality_level": "High",
    }, 201, token=admin)
    asset_id = asset["asset_id"]
    asset_path = f"/assets/{asset_id}/AdamYahya"
    require(stack.get("assets", asset_path, token=admin)["asset_id"] == asset_id, "Asset lookup failed.")

    incident = stack.write("POST", "incidents", INCIDENTS, {
        "title": "Compose lab malware review", "description": "Verify the defensive incident workflow.",
        "category": "Malware", "severity_level": "High", "reporter_id": reporter, "asset_id": asset_id,
    }, 201, token=reporter_token)
    return asset_id, f"{INCIDENTS}/{incident['incident_id']}", asset_path


def notifications_and_assignment(stack, admin, accounts, incident_path):
    analyst, analyst_token = accounts["analyst"]
    _, other_admin = accounts["otheradmin"]
    fixture = {"user_id": analyst, "message": "Record the Compose integration run.",
               "notification_type": "System Notification", "severity_level": "High"}

    def create(title, token, status):
        _, response = stack.request("POST", "notifications", NOTIFICATIONS, status, token=token,
                                    body={**fixture, "title": title})
        return response

    create("First admitted notification", admin, 201)
    create("Second admitted notification", admin, 201)
    response = create("Rejected fixture notification", admin, 429)
    delay = int(response.headers["Retry-After"])
    require(1 <= delay <= WINDOW, "Unexpected Retry-After for the fixed window.")
    ready_at = time.monotonic() + delay
    create("Other administrator notification", other_admin, 201)
    assigned = stack.write("PUT", "incidents", incident_path + "/assign",
                           {"analyst_id": analyst}, 200, token=admin)
    require(assigned["assigned_analyst_id"] == analyst, "S3 failed to assign the analyst.")
    create("Still throttled after assignment", admin, 429)
    history = stack.get("notifications", f"{NOTIFICATIONS}/user/{analyst}", token=analyst_token)
    require(len(history) == 4, "Expected three admitted HTTP creates and one S3 assignment notification.")
    matches = [item for item in history if item["notification_type"] == "Incident Assignment"]
    require(len(matches) == 1 and f"#{assigned['incident_id']}" in matches[0]["title"],
            "Missing or duplicate assignment notification.")
    notice = matches[0]
    path = f"{NOTIFICATIONS}/{notice['notification_id']}"
    require(stack.get("notifications", path, token=analyst_token) == notice, "Notice retrieval failed.")
    marked = stack.write("PUT", "notifications", path + "/read", None, 200, token=analyst_token)
    require(marked["status"] == "Read" and marked["read_date"], "Read timestamp was not recorded.")
    print("S3 created the assignment notification while the same administrator's S8 HTTP quota was full.",
          flush=True)
    return ready_at, create, Record("incidents", incident_path, analyst_token, assigned), Record(
        "notifications", path, analyst_token, marked,
    )


def catalog_and_recommendation(stack, admin, accounts, incident):
    _, analyst = accounts["analyst"]
    _, other_analyst = accounts["backupanalyst"]
    catalog = {}
    for name, category, severity in (("Critical malware", "Malware", "Critical"),
                                     ("High malware", "malware", "High"),
                                     ("Other high malware", "MALWARE", "High"),
                                     ("High phishing", "Phishing", "High")):
        playbook = stack.write("POST", "playbooks", PLAYBOOKS, {
            "playbook_name": name, "description": "Confirm impact and document the response.",
            "incident_category": category, "severity_level": severity,
        }, 201, token=admin)
        catalog[name] = playbook["playbook_id"]
    playbook_path = f"{PLAYBOOKS}/{catalog['High malware']}"
    stack.write("POST", "playbooks", playbook_path + "/actions", {
        "step_number": 1, "action_description": "Record affected systems.",
    }, 201, token=analyst)
    detail = stack.get("playbooks", playbook_path, token=admin)
    require(len(detail["response_actions"]) == len(detail["action_history"]) == 1,
            "S9 did not persist the response action and its history.")
    route = f"{PLAYBOOKS}/recommendations/{incident.data['incident_id']}"
    stack.get("playbooks", route, 403, token=other_analyst)
    before = stack.fingerprint()
    recommended = stack.get("playbooks", route, token=analyst)
    ranked = recommended["recommendations"]
    require([row["playbook_id"] for row in ranked] ==
            [catalog[name] for name in ("High malware", "Other high malware", "Critical malware")],
            "S9 ranking did not use category, severity and the deterministic tie-break.")
    require([row["rank"] for row in ranked] == [1, 2, 3] and
            [row["severity_distance"] for row in ranked] == [0, 0, 1] and
            all(len(row["reasons"]) == 2 for row in ranked),
            "The recommendation result is missing rank or explanations.")
    require(recommended["incident"] == {"incident_id": incident.data["incident_id"],
                                        "category": "Malware", "severity_level": "High"},
            "The response exposed unexpected incident fields.")
    require(stack.get("playbooks", route, token=analyst) == recommended, "Recommendations changed on repeat.")
    require(stack.fingerprint() == before, "Successful recommendations altered SQLite data.")
    print("Repeated recommendation bodies and SQLite state fingerprints match.", flush=True)
    return Record("playbooks", playbook_path, admin, detail), Record("playbooks", route, analyst, recommended)


def threats_vulnerabilities_and_reports(stack, admin, asset_id):
    threat = stack.write("POST", "threats", THREATS, {
        "threat_type": "Domain", "threat_value": "lab-malware.example.test",
        "description": "Reserved test-domain indicator for defensive triage.",
        "severity_level": "High", "source": "Compose fixture",
    }, 201, token=admin)
    vulnerability = stack.write("POST", "vulnerabilities", VULNERABILITIES + "/AdamYahya", {
        "title": "Compose fixture finding", "description": "Synthetic finding for the lab report.",
        "cve_id": "CVE-2099-99999", "cvss_score": 8.1, "severity_level": "High",
        "asset_id": asset_id, "discovery_source": "Compose fixture",
    }, 201, token=admin)
    threat_record = Record("threats", f"{THREATS}/{threat['threat_id']}", admin, threat)
    vuln_record = Record("vulnerabilities",
                         f"{VULNERABILITIES}/{vulnerability['vulnerability_id']}/AdamYahya",
                         admin, vulnerability)
    threat_record.verify(stack)
    vuln_record.verify(stack)

    actions = {"incidents": "Incident assigned", "notifications": "Notification read",
               "playbooks": "Response action added", "threats": "Threat added",
               "vulnerabilities": "Vulnerability created"}
    for service, action in actions.items():
        matches = stack.get("logs", LOGS + "/search", token=admin,
                            params={"related_service": service, "action": action})
        require(any(row["related_service"] == service and row["action"] == action for row in matches),
                f"S5 could not find the {service} audit record.")
    summary = stack.get("reports", REPORTS + "/summary", token=admin)
    for name, count in {"users": 5, "assets": 1, "total_incidents": 1, "total_threats": 1}.items():
        require(summary[name] == count, f"Unexpected S6 summary count for {name}.")
    vulnerable = stack.get("reports", REPORTS + "/vulnerabilities", token=admin)
    require(vulnerable["total_vulnerabilities"] == 1, "S6 missed the S7 finding.")
    activities = stack.get("reports", REPORTS + "/activity", token=admin)
    require(activities["total_activities"] >= len(actions) and activities["successful_logins"] == 5,
            "S6 activity did not include S5 audit data.")
    return threat_record, vuln_record


def demonstrate_workflow(stack):
    print("\n=== End-to-end workflow and enhancements ===", flush=True)
    stack.get("incidents", LIVE)
    ready = stack.get("incidents", READY)
    require(ready == {"ready": True, "dependencies": {"sqlite": "ready", "s1": "ready"}},
            "The S3 readiness payload did not report both dependencies.")
    admin, accounts = register_users(stack)
    asset_id, incident_path, asset_path = establish_incident(stack, admin, accounts)
    ready_at, create, incident, notice = notifications_and_assignment(stack, admin, accounts, incident_path)
    playbook, recommendation = catalog_and_recommendation(stack, admin, accounts, incident)
    threat, vulnerability = threats_vulnerabilities_and_reports(stack, admin, asset_id)
    wait = max(0, ready_at - time.monotonic()) + 0.25
    time.sleep(wait)
    create("Admitted after quota window", admin, 201)
    print("S8 admitted the same administrator after the original window elapsed.", flush=True)
    asset = Record("assets", asset_path, admin, stack.get("assets", asset_path, token=admin))
    return admin, accounts, (asset, incident, notice, playbook, recommendation, threat, vulnerability)



def dependency_checks(stack, admin, accounts, incident, notice, recommendation):
    print("\n=== Controlled dependency failures and recovery ===", flush=True)
    stack.compose("stop", "users")
    not_ready = stack.get("incidents", READY, 503)
    require(not_ready == {"ready": False,
                          "dependencies": {"sqlite": "ready", "s1": "unavailable"}},
            "S3 did not distinguish the failed S1 dependency.")
    stack.get("incidents", LIVE)
    stack.write("PUT", "incidents", incident.path + "/assign",
                {"analyst_id": accounts["backupanalyst"][0]}, 503, token=admin)
    incident.verify(stack)
    notice.verify(stack)
    stack.get("reports", REPORTS + "/summary", 503, token=admin)
    stack.compose("start", "users")
    stack.wait_for("users")
    stack.wait_for("incidents")
    stack.get("incidents", READY)
    stack.get("reports", REPORTS + "/summary", token=admin)
    print("S3 readiness and S6 summary recovered after S1 restarted.", flush=True)

    stack.compose("stop", "incidents")
    failed, result = stack.request("GET", "playbooks", recommendation.path, 503,
                                   token=recommendation.token)
    require(failed is None and result.json()["message"] == "The incidents service is unavailable",
            "S9 returned an unexpected dependency error.")
    stack.get("reports", REPORTS + "/incidents", 503, token=admin)
    stack.compose("start", "incidents")
    stack.wait_for("incidents")
    recommendation.verify(stack)
    stack.get("reports", REPORTS + "/incidents", token=admin)
    print("S9 recommendation and S6 incident report recovered after S3 restarted.", flush=True)


def persistence_checks(stack, admin, records):
    print("\n=== Idempotent initialization and persistence ===", flush=True)
    before = stack.fingerprint()
    stack.compose("run", "--rm", "--no-deps", "db-init")
    require(stack.fingerprint() == before, "Repeating database initialization modified existing rows.")
    print("Repeating SQLite schema and migration initialization preserved the complete row fingerprint.",
          flush=True)

    notice = next(record for record in records if record.service == "notifications")
    original_container = stack.states()["notifications"]["ID"]
    stack.compose("restart", "notifications")
    stack.wait_for("notifications")
    require(stack.states()["notifications"]["ID"] == original_container,
            "A restart must retain the existing S8 container.")
    notice.verify(stack)

    stack.compose("up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "80",
                  "notifications")
    stack.refresh_ports("notifications")
    require(stack.states()["notifications"]["ID"] != original_container,
            "The S8 container was not recreated.")
    notice.verify(stack)
    print("The notification and original read timestamp survived restart and container recreation.",
          flush=True)

    first_logs = stack.compose("logs", "--no-color")
    stack.compose("down")
    owner = stack.docker("volume", "inspect", "--format",
                         '{{index .Labels "com.docker.compose.project"}}', stack.volume)
    require(owner == stack.name, "Compose down did not retain the project SQLite volume.")

    stack.compose("up", "--build", "-d", "--wait", "--wait-timeout", "100")
    stack.inspect_startup()
    for record in records:
        record.verify(stack)
    report = stack.get("reports", REPORTS + "/summary", token=admin)
    require(report["total_incidents"] == 1 and report["total_threats"] == 1,
            "S6 totals did not persist across full stack recreation.")
    audit = stack.get("logs", LOGS + "/search", token=admin,
                      params={"action": "Incident assigned", "related_service": "incidents"})
    require(len(audit) == 1, "The S3 assignment audit record did not persist exactly once.")
    stack.integrity()
    logs = stack.compose("logs", "--no-color")
    require(not re.search(r"traceback|database( table)? is locked|unrecoverable|operationalerror",
                          first_logs + "\n" + logs, re.IGNORECASE),
            "Runtime logs contained an unexpected exception or SQLite lock failure.")
    print("Seven saved HTTP results, S5 audit history, S6 totals and SQLite integrity survived down/up.",
          flush=True)


def run(*, keep_volume=False):
    with tempfile.TemporaryDirectory(prefix="eeceint-env-") as temp:
        stack = Stack(Path(temp))
        stack.ensure_disposable()
        try:
            stack.compose("config", "--quiet")
            services = stack.compose("config", "--services")
            require(set(services.splitlines()) == {*PORTS, "db-init"}, "Unexpected Compose topology.")
            stack.compose("config", "--images")
            stack.compose("build")
            stack.compose("up", "-d", "--wait", "--wait-timeout", "100")
            stack.inspect_startup()
            admin, accounts, records = demonstrate_workflow(stack)
            _, incident, notice, _, recommendation, _, _ = records
            dependency_checks(stack, admin, accounts, incident, notice, recommendation)
            persistence_checks(stack, admin, records)
        except Exception:
            stack.compose("ps", "--all", check=False)
            stack.compose("logs", "--no-color", check=False)
            raise
        finally:
            stack.session.close()
            stack.compose("down")
            if not keep_volume:
                stack.remove_disposable_volume()
        print("PASS: all nine real services, integrated enhancements, dependency recovery and persistence.",
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep-volume", action="store_true",
                        help="keep this run's isolated SQLite volume after cleanup")
    run(keep_volume=parser.parse_args().keep_volume)


if __name__ == "__main__":
    main()
