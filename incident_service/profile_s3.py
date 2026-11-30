"""Profile real S3 requests with a seeded SQLite database and loopback S1."""

import argparse
from contextlib import contextmanager
import cProfile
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
import requests
from werkzeug.serving import WSGIRequestHandler, make_server

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from incident_service import app as incidents
from incident_service import repository
from user_service.app import app as users

ACCOUNT_COUNT = 600
INCIDENT_COUNT = 800
HOT_NOTES = 400
SCENARIOS = ("detail", "list", "directory", "assignment")


class QuietRequestHandler(WSGIRequestHandler):
    def log_request(self, code="-", size="-"):
        pass


def seed_database():
    init_schema()
    with get_connection() as conn:
        conn.executemany(
            "INSERT INTO users (full_name, username, email, password_hash, department, role, created_at) "
            "VALUES (?, ?, ?, 'unused', 'Security', ?, '2026-10-20 09:00:00')",
            ((f"Sample Account {index}", f"sample{index}", f"sample{index}@example.test",
              config.ROLE_ADMIN if index == 1 else config.ROLE_ANALYST)
             for index in range(1, ACCOUNT_COUNT + 1)),
        )
        conn.execute(
            "INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, criticality_level) "
            "VALUES ('Benchmark server', 'Server', '192.0.2.20', 'Security', 1, 'High')"
        )
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity_level, reporter_id, asset_id, "
            "creation_date) VALUES (?, ?, 'Access review', 'High', 1, 1, '2026-10-20')",
            ((f"Seeded incident {index}", "Detailed incident description. " * 8)
             for index in range(1, INCIDENT_COUNT + 1)),
        )
        conn.executemany(
            "INSERT INTO investigation_notes (incident_id, analyst_id, note_content, created_at) "
            "VALUES (1, 2, ?, '2026-10-20 09:00:00')",
            ((f"Note {index}: " + "Reviewed account activity and asset logs. " * 7,)
             for index in range(1, HOT_NOTES + 1)),
        )


@contextmanager
def fixture():
    with tempfile.TemporaryDirectory(prefix="eece-s3-profile-") as temp:
        server = make_server("127.0.0.1", 0, users, threaded=True, request_handler=QuietRequestHandler)
        url = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        with patch.object(config, "DB_PATH", str(Path(temp) / "profiles.db")), patch.dict(
            "os.environ", {"USERS_SERVICE_URL": url}
        ):
            seed_database()
            thread.start()
            try:
                yield incidents.app.test_client(), url
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


def run_batch(scenario, count, client, s1_url, headers):
    base = incidents.BASE_ROUTE
    for index in range(count):
        if scenario == "detail":
            response = client.get(f"{base}/1", headers=headers)
        elif scenario == "list":
            response = client.get(base, headers=headers)
        elif scenario == "directory":
            response = requests.get(f"{s1_url}/users/AdamYahya", headers=headers, timeout=5)
        else:
            response = client.put(f"{base}/1/assign", headers=headers, json={"analyst_id": 2 + index % 2})
        if response.status_code != 200:
            raise RuntimeError(f"{scenario} returned unexpected HTTP {response.status_code}")


def benchmark(output, runs, count, client, s1_url, headers):
    results = {}
    for scenario in SCENARIOS:
        args = (scenario, count, client, s1_url, headers)
        for _ in range(2):
            run_batch(*args)
        samples = []
        for _ in range(runs):
            start = time.perf_counter_ns()
            run_batch(*args)
            samples.append((time.perf_counter_ns() - start) / count / 1_000_000)
        rss = [memory_usage((run_batch, args), interval=0.01, max_usage=True, max_iterations=1)
               for _ in range(3)]
        results[scenario] = {
            "ms_per_request": samples,
            "median_ms": statistics.median(samples),
            "min_ms": min(samples),
            "max_ms": max(samples),
            "stdev_ms": statistics.stdev(samples) if len(samples) > 1 else 0,
            "peak_rss_mib": rss,
            "median_peak_rss_mib": statistics.median(rss),
        }
        summary = results[scenario]
        print(f"{scenario:10} {summary['median_ms']:8.3f} ms/request "
              f"({min(samples):.3f}–{max(samples):.3f}) | peak median {statistics.median(rss):.2f} MiB")
    record = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "sqlite": sqlite3.sqlite_version,
        "seed": {"accounts": ACCOUNT_COUNT, "incidents": INCIDENT_COUNT, "hot_incident_notes": HOT_NOTES},
        "requests_per_run": count,
        "timed_runs": runs,
        "warmup_runs": 2,
        "rss_runs": 3,
        "rss_interval_seconds": 0.01,
        "scenarios": results,
    }
    (output / "benchmark.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def write_profiles(output, count, client, s1_url, headers):
    def workload():
        for scenario in SCENARIOS:
            run_batch(scenario, count, client, s1_url, headers)

    cpu = cProfile.Profile()
    cpu.runcall(workload)
    cpu.dump_stats(str(output / "cpu.prof"))
    with (output / "cpu.txt").open("w", encoding="utf-8") as stream:
        pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(65)
        stream.write("\nSelected S3 call counts and timings\n")
        pstats.Stats(cpu, stream=stream).sort_stats("cumulative").print_stats(r"incident_service")

    targets = [incidents.assign_incident, incidents.check_analyst_via_api,
               repository.get_by_id, repository.get_all]
    if hasattr(repository, "get_summary"):
        targets.append(repository.get_summary)
    lines = LineProfiler()
    memory = MemoryLineProfiler()
    for function in targets:
        unwrapped = getattr(function, "__wrapped__", function)
        lines.add_function(unwrapped)
        memory.add_function(unwrapped)
    lines(workload)()
    with (output / "lines.txt").open("w", encoding="utf-8") as stream:
        lines.print_stats(stream=stream)
    memory(workload)()
    with (output / "memory-lines.txt").open("w", encoding="utf-8") as stream:
        show_results(memory, stream=stream)
    print("Wrote cProfile, line_profiler and memory_profiler reports")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--requests", type=int, default=24)
    args = parser.parse_args()
    if args.runs < 1 or args.requests < 2 or args.requests % 2:
        parser.error("Use at least one run and a positive even number of requests per run.")
    args.output.mkdir(parents=True, exist_ok=True)
    headers = {"Authorization": "Bearer " + create_token({"user_id": 1, "role": config.ROLE_ADMIN})}
    with fixture() as (client, s1_url):
        benchmark(args.output, args.runs, args.requests, client, s1_url, headers)
        write_profiles(args.output, args.requests, client, s1_url, headers)


if __name__ == "__main__":
    main()
