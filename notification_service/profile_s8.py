"""Profile S8 search, JSON encoding and read tracking on seeded SQLite data."""

import argparse
from collections import Counter
from contextlib import contextmanager
import cProfile
import json
from pathlib import Path
import platform
import pstats
import sqlite3
import statistics
import tempfile
import time
from unittest.mock import patch

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from common.errors import success_response
from notification_service import app as notifications
from notification_service import repository

ROW_COUNT = 2400
CASES = ("search", "serialize", "mark_read")


def seed_database():
    init_schema()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO users (full_name, username, email, password_hash, department, role) "
            "VALUES ('Benchmark Administrator', 'bench', 'bench@example.test', 'unused', 'Security', "
            "'Security Administrator')"
        )
        conn.executemany(
            "INSERT INTO notifications (user_id, title, message, notification_type, severity_level, "
            "created_at, is_read, read_date) VALUES (1, ?, ?, ?, ?, '2026-10-20 09:00:00', ?, ?)",
            ((f"Seeded notification {i}", "Review and acknowledge the sample notification. " * 3,
              "Security Alert" if i % 2 else "System Notification", "High" if i % 4 else "Low",
              int(i % 3 == 0), "2026-10-20 10:00:00" if i % 3 == 0 else None)
             for i in range(1, ROW_COUNT + 1)),
        )


@contextmanager
def fixture():
    # Use the same code and dataset on both Git snapshots. Keep the benchmark
    # under quota even when all search batches share one authenticated identity.
    with tempfile.TemporaryDirectory(prefix="eece-s8-profile-") as temp, patch.object(
        config, "DB_PATH", str(Path(temp) / "notifications.db")
    ):
        seed_database()
        headers = {"Authorization": "Bearer " + create_token({"user_id": 1, "role": config.ROLE_ADMIN})}
        with notifications.app.app_context():
            yield notifications.app.test_client(), headers, repository.search({"severity_level": "High"})


def run_batch(case, count, client, headers, rows):
    for i in range(count):
        if case == "search":
            response = client.get(f"{notifications.BASE_ROUTE}/search?severity_level=High", headers=headers)
        elif case == "serialize":
            response, _ = success_response("Notifications retrieved successfully", rows)
        else:
            response = client.put(f"{notifications.BASE_ROUTE}/{i + 1}/read", headers=headers)
        if response.status_code != 200:
            raise RuntimeError(f"{case} returned HTTP {response.status_code}")


def database_operations(args):
    counts = Counter()
    connect = sqlite3.connect

    def on_sql(sql):
        verb = sql.split(None, 1)[0].upper()
        if verb in {"SELECT", "UPDATE", "INSERT", "DELETE"}:
            counts[verb] += 1

    def traced_connect(*parameters, **options):
        conn = connect(*parameters, **options)
        counts["connections"] += 1
        conn.set_trace_callback(on_sql)
        return conn

    with patch.object(sqlite3, "connect", traced_connect):
        run_batch(args[0], 1, *args[2:])
    return dict(counts)


def benchmark(output, runs, count, client, headers, rows):
    results = {}
    for name in CASES:
        args = (name, count, client, headers, rows)
        for _ in range(2):
            run_batch(*args)
        samples = []
        for _ in range(runs):
            start = time.perf_counter_ns()
            run_batch(*args)
            samples.append((time.perf_counter_ns() - start) / count / 1_000_000)
        rss = [memory_usage((run_batch, args), interval=0.01, max_usage=True, max_iterations=1)
               for _ in range(3)]
        results[name] = {
            "median_ms": statistics.median(samples),
            "min_ms": min(samples), "max_ms": max(samples),
            "stdev_ms": statistics.stdev(samples) if len(samples) > 1 else 0,
            "ms_per_request": samples,
            "median_peak_rss_mib": statistics.median(rss),
            "peak_rss_mib": rss,
            "db_operations_per_request": database_operations(args),
        }
        data = results[name]
        print(f"{name:10} {data['median_ms']:7.3f} ms "
              f"({min(samples):.3f}–{max(samples):.3f}) | RSS {statistics.median(rss):.2f} MiB "
              f"| SQL {data['db_operations_per_request']}")
    record = {
        "python": platform.python_version(), "platform": platform.platform(),
        "sqlite": sqlite3.sqlite_version, "notification_rows": ROW_COUNT,
        "rows_per_search": len(rows), "requests_per_run": count, "timed_runs": runs,
        "warmup_runs": 2, "rss_runs": 3, "rss_interval_seconds": 0.01,
        "scenarios": results,
    }
    (output / "benchmark.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def write_profiles(output, count, client, headers, rows):
    def workload():
        for name in CASES:
            run_batch(name, count, client, headers, rows)

    cpu = cProfile.Profile()
    cpu.runcall(workload)
    cpu.dump_stats(str(output / "cpu.prof"))
    with (output / "cpu.txt").open("w", encoding="utf-8") as stream:
        pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(60)
        stream.write("\nSelected S8 functions\n")
        pstats.Stats(cpu, stream=stream).sort_stats("cumulative").print_stats(r"notification_service")
        stream.write("\nSelected response and database functions\n")
        pstats.Stats(cpu, stream=stream).sort_stats("cumulative").print_stats(
            r"provider.py.*response|encoder.py.*iterencode|db.py.*get_connection|db.py.*fetch_all"
        )

    targets = [notifications.mark_notification_read, notifications.search_notifications,
               repository.mark_read, repository.get_by_id, repository.search, success_response]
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
    print("Wrote cProfile, line_profiler and memory_profiler outputs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--requests", type=int, default=16)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.requests <= ROW_COUNT:
        parser.error("Use at least one run and a valid number of requests.")
    args.output.mkdir(parents=True, exist_ok=True)
    with fixture() as (client, headers, rows):
        benchmark(args.output, args.runs, args.requests, client, headers, rows)
        write_profiles(args.output, args.requests, client, headers, rows)


if __name__ == "__main__":
    main()
