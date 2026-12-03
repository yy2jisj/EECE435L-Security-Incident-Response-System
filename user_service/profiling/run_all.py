"""Run every Service 1 profiler on the same workload and save the reports.

Implemented by: Adam Yahya

Usage (from ``user_service/``): ``python -m user_service.profiling.run_all --label before``.
Reports go to ``profiling/results/<label>/``. ``compare.py`` reads ``summary.json``.
"""
import argparse
import cProfile
import io
import json
import os
import platform
import pstats
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from user_service.profiling import workload

RESULTS = Path(__file__).resolve().parent / "results"
TIMING_REPEATS = int(os.environ.get("PROFILE_REPEATS", 3))


def write(folder, name, text):
    (folder / name).write_text(text, encoding="utf-8")
    print(f"  wrote {folder.name}/{name}")


def environment_report(label):
    from importlib.metadata import version

    import psutil
    lines = [
        f"label:            {label}",
        f"date (UTC):       {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}",
        f"machine:          {platform.machine()} / {platform.platform()}",
        f"cpu cores:        {psutil.cpu_count(logical=True)}",
        f"memory:           {psutil.virtual_memory().total / 2**30:.1f} GiB",
        f"python:           {sys.version.split()[0]}",
        f"flask:            {version('flask')}",
        f"sqlite:           {__import__('sqlite3').sqlite_version}",
        f"profiling db:     {workload.PROFILE_DB.relative_to(workload.SERVICE_DIR)}",
        f"synthetic users:  {workload.N_USERS} (+ admin)",
        f"scenarios:        lookup={workload.N_LOOKUPS} login={workload.N_LOGINS} "
        f"conflict={workload.N_CONFLICTS} list={workload.N_LISTS}",
        f"timing repeats:   {TIMING_REPEATS} (median reported)",
    ]
    return "\n".join(lines) + "\n"


def fresh_workload():
    """Rebuild the profiling database and return a ready Workload."""
    workload.build_database()
    return workload.Workload(workload.new_client())


def run_timing():
    """Median wall-clock time per scenario over TIMING_REPEATS fresh databases."""
    samples = {name: [] for name in workload.Workload.SCENARIOS}
    for _ in range(TIMING_REPEATS):
        run = fresh_workload()
        for name in workload.Workload.SCENARIOS:
            start = time.perf_counter()
            getattr(run, name)()
            samples[name].append(time.perf_counter() - start)
    sizes = {"lookup": workload.N_LOOKUPS, "login": workload.N_LOGINS,
             "conflict": workload.N_CONFLICTS, "list": workload.N_LISTS}
    result, lines = {}, ["scenario   requests   total (s)   per request (ms)"]
    for name, values in samples.items():
        total = statistics.median(values)
        per_request = total / sizes[name] * 1000
        result[name] = {"total_s": round(total, 4), "per_request_ms": round(per_request, 3)}
        lines.append(f"{name:<10} {sizes[name]:>8}   {total:>9.3f}   {per_request:>16.3f}")
    lines.append(f"{'all':<10} {sum(sizes.values()):>8}   "
                 f"{sum(r['total_s'] for r in result.values()):>9.3f}")
    return result, "\n".join(lines) + "\n"


def run_cprofile(folder):
    run = fresh_workload()
    profiler = cProfile.Profile()
    profiler.enable()
    run.run_all()
    profiler.disable()
    profiler.dump_stats(folder / "cprofile.prof")
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out).strip_dirs()
    out.write("=== Top 25 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(25)
    out.write("\n=== Top 25 by own (total) time ===\n")
    stats.sort_stats("tottime").print_stats(25)
    return round(stats.total_tt, 4), out.getvalue()


def run_line_profiler():
    from line_profiler import LineProfiler

    from common import db
    from user_service import app as service, models, repository

    run = fresh_workload()
    profiler = LineProfiler()
    # Functions are matched by code object, so the views run unmodified;
    # decorated views are profiled through their __wrapped__ function.
    for endpoint in ("register", "login", "get_user", "get_all_users"):
        view = service.app.view_functions[endpoint]
        profiler.add_function(getattr(view, "__wrapped__", view))
    for module, names in ((repository, ("get_by_username", "username_exists",
                                        "find_for_login", "get_all")),
                          (db, ("fetch_all",))):
        for name in names:
            profiler.add_function(getattr(module, name))
    profiler.add_function(models.User.__init__)
    with profiler:
        run.run_all()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    return out.getvalue()


def run_memory_profiler():
    """Peak memory of one GET /users (20 001 users), run first in a fresh process.

    memory_profiler gives the RSS peak. tracemalloc gives the exact bytes allocated
    by Python objects during one request.
    """
    import tracemalloc

    from memory_profiler import LineProfiler, memory_usage, show_results

    from common import db
    from user_service import app as service, repository

    run = fresh_workload()
    run.lookup(5)                       # warm-up: imports and JSON provider, not the list
    baseline = memory_usage(-1, interval=0.01, timeout=0.2, max_usage=True)
    peak = memory_usage((run.list, (1,)), interval=0.002, max_usage=True,
                        include_children=False)
    tracemalloc.start()
    run.list(1)
    traced_peak = tracemalloc.get_traced_memory()[1] / 2**20
    tracemalloc.stop()
    lines = [f"RSS before the first GET /users:      {baseline:.1f} MiB",
             f"RSS peak during the first GET /users: {peak:.1f} MiB",
             f"RSS increase:                         {peak - baseline:.1f} MiB",
             f"tracemalloc peak during GET /users:   {traced_peak:.1f} MiB", ""]

    profiler = LineProfiler()
    view = service.app.view_functions["get_all_users"]
    for function in (getattr(view, "__wrapped__", view), repository.get_all, db.fetch_all):
        profiler.add_function(function)
    profiler(run.list)(1)            # trace one GET /users through the real code
    out = io.StringIO()
    show_results(profiler, stream=out, precision=2)
    numbers = {"rss_increase_mib": round(peak - baseline, 2),
               "traced_peak_mib": round(traced_peak, 2)}
    return numbers, "\n".join(lines) + out.getvalue()


def run_query_plans():
    from common.db import get_connection
    queries = {
        "find_for_login": ("SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ?",
                           ("USER01234", "user01234")),
        "get_by_username": ("SELECT user_id FROM users WHERE username = ? COLLATE NOCASE",
                            ("USER01234",)),
        "email_exists": ("SELECT user_id FROM users WHERE email = ?", ("user01234@example.test",)),
    }
    lines = []
    with get_connection() as conn:
        for name, (sql, params) in queries.items():
            plan = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
            start = time.perf_counter()
            for _ in range(200):
                conn.execute(sql, params).fetchall()
            per_query = (time.perf_counter() - start) / 200 * 1000
            lines.append(f"{name}: {sql}")
            lines.extend("    " + row["detail"] for row in plan)
            lines.append(f"    average over 200 runs: {per_query:.3f} ms\n")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--label", default="before", help="results sub-folder name")
    parser.add_argument("--only", choices=("timing", "cprofile", "line", "memory", "plans"),
                        help="run a single profiler")
    args = parser.parse_args()
    folder = RESULTS / args.label
    folder.mkdir(parents=True, exist_ok=True)
    summary_file = folder / "summary.json"
    summary = json.loads(summary_file.read_text()) if summary_file.exists() else {}
    print(f"Profiling Service 1 -> {folder}")
    write(folder, "environment.txt", environment_report(args.label))

    if args.only in (None, "memory"):          # first: needs a fresh process
        summary["memory"], text = run_memory_profiler()
        write(folder, "memory.txt", text)
    if args.only in (None, "timing"):
        summary["timing"], text = run_timing()
        write(folder, "timing.txt", text)
    if args.only in (None, "cprofile"):
        summary["cprofile_total_s"], text = run_cprofile(folder)
        write(folder, "cprofile.txt", text)
    if args.only in (None, "line"):
        write(folder, "line_profile.txt", run_line_profiler())
    if args.only in (None, "plans"):
        workload.build_database()
        write(folder, "query_plans.txt", run_query_plans())
    summary_file.write_text(json.dumps(summary, indent=2) + "\n")
    print("  wrote summary.json")


if __name__ == "__main__":
    main()
