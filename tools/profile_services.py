"""Run identical S4-S6 workloads before and after each optimization."""
import argparse
import cProfile
import os
import platform
import pstats
import random
import sqlite3
import statistics
import tempfile
import time
from unittest.mock import patch

from line_profiler import LineProfiler
from memory_profiler import memory_usage

from common import config
from common.auth import create_token
from common.db import get_connection, init_schema
from log_service import repository
from report_service import statistics as reports
from threat_service.app import BASE_ROUTE, app, get_all_threats


def threat_case(improved):
    init_schema()
    with get_connection() as conn:
        conn.execute("INSERT INTO users(full_name,username,email,password_hash,department,role) "
                     "VALUES ('QA','qa','qa@example.test','unused','QA',?)", (config.ROLE_ADMIN,))
        conn.executemany("INSERT INTO threats(threat_type,threat_value,description,severity_level,source) "
                         "VALUES ('Other',?,'fixture','Low','QA')", ((str(i),) for i in range(1500)))
    token = create_token({"user_id": 1, "role": config.ROLE_ADMIN})
    client = app.test_client()
    app.config["THREAT_CACHE_ENABLED"] = improved

    def read():
        response = client.get(BASE_ROUTE, headers={"Authorization": "Bearer " + token})
        assert response.status_code == 200
        return response.data

    return read, get_all_threats.__wrapped__, "authorized HTTP catalogue, 1500 indicators"


def log_case(improved):
    init_schema()
    with get_connection() as conn:
        if not improved:
            conn.execute("DROP INDEX logs_by_calendar_day")
        conn.executemany("INSERT INTO logs(action,description,severity_level,related_service,timestamp) "
                         "VALUES ('Read','QA','Information','logs',?)",
                         (("2026-01-01" if i % 1000 == 0 else "2026-01-02",) for i in range(40000)))
        print("Plan:", conn.execute("EXPLAIN QUERY PLAN SELECT * FROM logs WHERE date(timestamp)=?",
                                    ("2026-01-01",)).fetchone()["detail"])

    def search():
        return repository.search({"date": "2026-01-01"})

    return search, repository.search, "calendar-day search, 40 matches among 40000 logs"


def previous_recent(logs, limit=5):
    newest = sorted(logs, key=lambda log: log["log_id"], reverse=True)
    return [{key: log[key] for key in ("log_id", "user_id", "action", "severity_level",
                                       "related_service", "timestamp")} for log in newest[:limit]]


def report_case(improved):
    ids = list(range(60000))
    random.Random(435).shuffle(ids)
    records = [dict(log_id=i, user_id=1, action="Read", severity_level="Information",
                    related_service="logs", timestamp="2026-01-01") for i in ids]
    method = reports.recent_activities if improved else previous_recent
    assert reports.recent_activities(records) == previous_recent(records)
    return lambda: method(records), method, "latest five activities, 60000 shuffled unique IDs"


def measure(service, mode):
    setup = {"threat": threat_case, "log": log_case, "report": report_case}[service]
    with tempfile.TemporaryDirectory() as tmp, patch.object(config, "DB_PATH", os.path.join(tmp, "qa.db")):
        work, target, workload = setup(mode == "after")
        print(f"{service} {mode} | Python {platform.python_version()} | {platform.system()} "
              f"{platform.machine()} | SQLite {sqlite3.sqlite_version}")
        print(workload)
        sample = work()  # warm imports, SQLite pages and (where enabled) the catalogue
        times = []
        for _ in range(15):
            start = time.perf_counter()
            result = work()
            times.append((time.perf_counter() - start) * 1000)
            assert result == sample
        print(f"Median request or function time (15 trials): {statistics.median(times):.3f} ms")
        cpu = cProfile.Profile()
        cpu.runcall(work)
        pstats.Stats(cpu).strip_dirs().sort_stats("cumulative").print_stats(8)
        profiler = LineProfiler(target)
        profiler.runcall(work)
        profiler.print_stats(stripzeros=True)
        readings = memory_usage((work, (), {}), interval=0.005, max_iterations=1)
        print(f"Sampled process RSS: peak {max(readings):.2f} MiB; "
              f"range {max(readings)-min(readings):.2f} MiB")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=("threat", "log", "report"))
    parser.add_argument("--mode", choices=("before", "after"))
    args = parser.parse_args()
    if args.mode:
        measure(args.service, args.mode)
    else:
        import subprocess
        import sys
        for mode in ("before", "after"):
            subprocess.run([sys.executable, "-m", "tools.profile_services", args.service,
                            "--mode", mode], check=True)
