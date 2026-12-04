"""Measure live S9 paths against deterministic, isolated SQLite fixtures."""

import argparse
from collections import Counter
from contextlib import contextmanager
import cProfile
from itertools import count
import json
from pathlib import Path
import platform
import pstats
import sqlite3
import statistics
import tempfile
from threading import Thread
import time
from unittest.mock import patch

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results
from werkzeug.serving import WSGIRequestHandler, make_server

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from common.errors import success_response
from incident_service.app import app as incidents
from playbook_service import app as playbooks
from playbook_service import repository

PLAYBOOKS, ACTIONS, HISTORY = 48, 160, 3200
LEGACY_CASES = ("add_action", "detail", "serialize_history", "unchanged_update")
SEVERITIES = ("Low", "Medium", "High", "Critical")


def seed():
    init_schema()
    with get_connection() as conn:
        conn.execute("INSERT INTO users (full_name, username, email, password_hash, department, role) "
                     "VALUES ('Benchmark', 'bench', 'bench@example.test', 'unused', 'Security', ?)",
                     (config.ROLE_ADMIN,))
        conn.execute("INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, "
                     "criticality_level) VALUES ('Fixture', 'Server', '192.0.2.14', 'Security', 1, 'High')")
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity_level, reporter_id, asset_id) "
            "VALUES (?, 'Fixture incident', ?, ?, 1, 1)",
            ((f"Incident {i}", "Malware" if i % 2 else "Phishing", severity)
             for i, severity in enumerate(SEVERITIES, 1)),
        )
        conn.executemany(
            "INSERT INTO playbooks (playbook_name, description, incident_category, severity_level, created_by) "
            "VALUES (?, 'Analyst-reviewed containment guidance', ?, ?, 1)",
            ((f"Playbook {i}", "Malware" if i % 3 else "Phishing", SEVERITIES[i % 4])
             for i in range(1, PLAYBOOKS + 1)),
        )
        conn.executemany(
            "INSERT INTO response_actions (playbook_id, action_description, step_number) VALUES (1, ?, ?)",
            ((f"Fixture step {i}", i) for i in range(1, ACTIONS + 1)),
        )
        conn.executemany(
            "INSERT INTO response_action_history (action_id, playbook_id, action_description, step_number, "
            "status, changed_by) VALUES (?, 1, ?, ?, ?, 1)",
            ((i % ACTIONS + 1, f"History {i}", i % ACTIONS + 1,
              ("Pending", "In Progress", "Completed")[i % 3]) for i in range(HISTORY)),
        )


class Workload:
    def __init__(self):
        self.client = playbooks.app.test_client()
        self.headers = {"Authorization": "Bearer " + create_token({"user_id": 1, "role": config.ROLE_ADMIN})}
        self.steps = count(10000)
        with get_connection() as conn:
            self.detail = repository.get_by_id(1, conn)

    def batch(self, case, size):
        for _ in range(size):
            root = playbooks.BASE_ROUTE
            if case == "add_action":
                response = self.client.post(f"{root}/1/actions", headers=self.headers, json={
                    "step_number": next(self.steps), "action_description": "Profiled response step",
                })
            elif case == "detail":
                response = self.client.get(f"{root}/1", headers=self.headers)
            elif case == "serialize_history":
                response, _ = success_response("Playbook retrieved successfully", self.detail)
            elif case == "unchanged_update":
                response = self.client.put(playbooks.ROUTE_PREFIX + "/actions/1/status",
                                           headers=self.headers, json={"status": "Pending"})
            else:
                response = self.client.get(f"{root}/recommendations/1", headers=self.headers)
            expected = 201 if case == "add_action" else 200
            if response.status_code != expected:
                raise RuntimeError(f"{case} returned HTTP {response.status_code}: {response.get_json()}")


def operations(workload, case):
    tallies = Counter()
    connect = sqlite3.connect

    def trace(sql):
        verb = sql.split()[0].upper()
        if verb in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            tallies[verb] += 1

    def traced_connect(*args, **kwargs):
        conn = connect(*args, **kwargs)
        tallies["connections"] += 1
        conn.set_trace_callback(trace)
        return conn

    with patch.object(sqlite3, "connect", traced_connect):
        workload.batch(case, 1)
    return dict(tallies)


def measure(workload, cases, runs, size):
    results = {}
    for case in cases:
        for _ in range(2):
            workload.batch(case, size)
        timings = []
        for _ in range(runs):
            start = time.perf_counter_ns()
            workload.batch(case, size)
            timings.append((time.perf_counter_ns() - start) / size / 1_000_000)
        rss = [memory_usage((workload.batch, (case, size)), interval=0.01,
                            max_usage=True, max_iterations=1) for _ in range(3)]
        results[case] = {
            "median_ms": statistics.median(timings),
            "min_ms": min(timings), "max_ms": max(timings), "stdev_ms": statistics.stdev(timings),
            "ms_per_call": timings, "median_peak_rss_mib": statistics.median(rss),
            "peak_rss_mib": rss, "db_operations_per_call": operations(workload, case),
        }
        data = results[case]
        print(f"{case:20} {data['median_ms']:.3f} ms ({min(timings):.3f}–{max(timings):.3f})"
              f" | RSS {data['median_peak_rss_mib']:.2f} MiB | SQL {data['db_operations_per_call']}",
              flush=True)
    return results


def profile(workload, cases, targets, output, size):
    def execute():
        for case in cases:
            workload.batch(case, size)

    profiles = (LineProfiler(), MemoryLineProfiler())
    for profiler in profiles:
        for function in targets:
            profiler.add_function(getattr(function, "__wrapped__", function))

    cpu = cProfile.Profile()
    cpu.runcall(execute)
    cpu.dump_stats(str(output / "cpu.prof"))
    with (output / "cpu.txt").open("w", encoding="utf-8") as stream:
        pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(45)
        pstats.Stats(cpu, stream=stream).sort_stats("cumulative").print_stats(r"playbook_service")
    line, memory = profiles
    line(execute)()
    with (output / "lines.txt").open("w", encoding="utf-8") as stream:
        line.print_stats(stream=stream)
    memory(execute)()
    with (output / "memory-lines.txt").open("w", encoding="utf-8") as stream:
        show_results(memory, stream=stream)


class QuietHandler(WSGIRequestHandler):
    def log_request(self, code="-", size="-"):
        pass


@contextmanager
def incident_server():
    server = make_server("127.0.0.1", 0, incidents, threaded=True, request_handler=QuietHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with patch.dict("os.environ", {"INCIDENTS_SERVICE_URL": f"http://127.0.0.1:{server.server_port}"}):
            yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def run(output, mode, runs, size):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="eece-s9-profile-") as temp, patch.object(
        config, "DB_PATH", str(Path(temp) / "playbooks.db")
    ), playbooks.app.app_context():
        seed()
        workload = Workload()
        if mode == "recommendations":
            from playbook_service import incident_client, recommendations

            with incident_server():
                cases = ("recommendations",)
                data = measure(workload, cases, runs, size)
                profile(workload, cases, [playbooks.recommend_playbooks, recommendations.rank,
                                          incident_client.fetch_incident], output, size)
        else:
            data = measure(workload, LEGACY_CASES, runs, size)
            profile(workload, LEGACY_CASES, [playbooks.add_response_action, playbooks.get_playbook,
                                             playbooks.update_response_action_status,
                                             repository.get_by_id, success_response], output, size)
    record = {
        "python": platform.python_version(), "platform": platform.platform(), "sqlite": sqlite3.sqlite_version,
        "seeded": {"playbooks": PLAYBOOKS, "actions": ACTIONS, "history": HISTORY, "incidents": 4},
        "warmups": 2, "timed_runs": runs, "requests_per_run": size, "rss_runs": 3,
        "rss_sample_seconds": 0.01, "scenarios": data,
    }
    (output / "benchmark.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=("existing", "recommendations"), default="existing")
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--requests", type=int, default=16)
    args = parser.parse_args()
    if args.runs < 2 or args.requests < 1:
        parser.error("use at least two runs with at least one request each")
    run(args.output, args.mode, args.runs, args.requests)


if __name__ == "__main__":
    main()
