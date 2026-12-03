"""Run every Service 2 profiler on the same workload and save the reports.

Implemented by: Adam Yahya

Usage (from ``asset_service/``): ``python -m asset_service.profiling.run_all --label before``.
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

from asset_service.profiling import workload

RESULTS = Path(__file__).resolve().parent / "results"
TIMING_REPEATS = int(os.environ.get("PROFILE_REPEATS", 3))
SIZES = {"detail": workload.N_DETAILS, "search": workload.N_SEARCHES,
         "create": workload.N_CREATES, "update": workload.N_UPDATES,
         "reject": workload.N_REJECTS, "list": workload.N_LISTS}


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
        f"synthetic data:   {workload.N_ASSETS} assets, {workload.N_INCIDENTS} incidents, "
        f"{workload.N_VULNERABILITIES} vulnerabilities, {workload.N_OWNERS} owners (+ admin)",
        "scenarios:        " + ", ".join(f"{name}={count}" for name, count in SIZES.items()),
        f"code profiled:    PROFILE_TARGET={os.environ.get('PROFILE_TARGET', 'current')}",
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
    result, lines = {}, ["scenario   requests   total (s)   per request (ms)"]
    for name, values in samples.items():
        total = statistics.median(values)
        per_request = total / SIZES[name] * 1000
        result[name] = {"total_s": round(total, 4), "per_request_ms": round(per_request, 3)}
        lines.append(f"{name:<10} {SIZES[name]:>8}   {total:>9.3f}   {per_request:>16.3f}")
    lines.append(f"{'all':<10} {sum(SIZES.values()):>8}   "
                 f"{sum(r['total_s'] for r in result.values()):>9.3f}")
    return result, "\n".join(lines) + "\n"


def run_cprofile():
    run = fresh_workload()
    profiler = cProfile.Profile()
    profiler.enable()
    run.run_all()
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out).strip_dirs()
    out.write("=== Top 25 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(25)
    out.write("\n=== Top 25 by own (total) time ===\n")
    stats.sort_stats("tottime").print_stats(25)
    return round(stats.total_tt, 4), out.getvalue()


def _functions():
    """Functions for line profiling; names that do not exist (yet) are skipped."""
    from common import audit, auth, db
    from asset_service import models

    service, repository = workload.target_modules()
    found = []
    for endpoint in ("add_asset", "search_assets", "get_asset", "update_asset",
                     "get_all_assets"):
        view = service.app.view_functions.get(endpoint)
        if view is not None:
            found.append(getattr(view, "__wrapped__", view))
    for module, names in ((repository, ("owner_exists", "insert_asset", "get_by_id",
                                        "get_all", "get_incidents", "get_vulnerabilities",
                                        "search", "update_asset")),
                          (db, ("fetch_all", "fetch_one", "execute")),
                          (auth, ("authenticate",)), (audit, ("log_event",))):
        found.extend(getattr(module, name) for name in names if hasattr(module, name))
    found.append(models.Asset.__init__)
    return found


def run_line_profiler():
    from line_profiler import LineProfiler

    run = fresh_workload()
    profiler = LineProfiler()
    for function in _functions():
        profiler.add_function(function)
    with profiler:
        run.run_all()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    return out.getvalue()


def run_memory_profiler():
    """Peak memory of one GET /assets (every asset), run first in a fresh process.

    memory_profiler gives the RSS peak. tracemalloc gives the exact bytes
    allocated by Python objects during one request.
    """
    import tracemalloc

    from memory_profiler import LineProfiler, memory_usage, show_results

    from common import db

    service, repository = workload.target_modules()
    run = fresh_workload()
    run.detail(5)                 # warm-up: imports and JSON provider, not the list
    baseline = memory_usage(-1, interval=0.01, timeout=0.2, max_usage=True)
    peak = memory_usage((run.list, (1,)), interval=0.002, max_usage=True,
                        include_children=False)
    tracemalloc.start()
    run.list(1)
    traced_peak = tracemalloc.get_traced_memory()[1] / 2**20
    tracemalloc.stop()
    lines = [f"RSS before the first GET /assets:      {baseline:.1f} MiB",
             f"RSS peak during the first GET /assets: {peak:.1f} MiB",
             f"RSS increase:                          {peak - baseline:.1f} MiB",
             f"tracemalloc peak during GET /assets:   {traced_peak:.1f} MiB", ""]
    profiler = LineProfiler()
    view = service.app.view_functions["get_all_assets"]
    for function in (getattr(view, "__wrapped__", view), repository.get_all, db.fetch_all):
        profiler.add_function(function)
    profiler(run.list)(1)         # trace one GET /assets through the real code
    out = io.StringIO()
    show_results(profiler, stream=out, precision=2)
    numbers = {"rss_increase_mib": round(peak - baseline, 2),
               "traced_peak_mib": round(traced_peak, 2)}
    return numbers, "\n".join(lines) + out.getvalue()


QUERIES = {
    "asset_by_id": ("SELECT asset_id FROM assets WHERE asset_id = ?", (2500,)),
    "incidents_of_asset": ("SELECT incident_id FROM incidents WHERE asset_id = ?", (2500,)),
    "vulnerabilities_of_asset": ("SELECT vulnerability_id FROM vulnerabilities "
                                 "WHERE asset_id = ?", (2500,)),
    "search_by_ip": ("SELECT asset_id FROM assets WHERE ip_address = ?", ("10.0.9.196",)),
    "search_by_type_and_criticality": (
        "SELECT asset_id FROM assets WHERE asset_type = ? AND criticality_level = ?",
        ("Server", "High")),
    "search_by_name_text": ("SELECT asset_id FROM assets WHERE asset_name LIKE ?",
                            ("%Asset 0123%",)),
    "search_by_department_text": ("SELECT asset_id FROM assets WHERE department LIKE ?",
                                  ("%Finan%",)),
}


def run_query_plans():
    from common.db import get_connection
    lines = []
    with get_connection() as conn:
        for name, (sql, params) in QUERIES.items():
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
    print(f"Profiling Service 2 -> {folder}")
    write(folder, "environment.txt", environment_report(args.label))

    if args.only in (None, "memory"):          # first: needs a fresh process
        summary["memory"], text = run_memory_profiler()
        write(folder, "memory.txt", text)
    if args.only in (None, "timing"):
        summary["timing"], text = run_timing()
        write(folder, "timing.txt", text)
    if args.only in (None, "cprofile"):
        summary["cprofile_total_s"], text = run_cprofile()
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
