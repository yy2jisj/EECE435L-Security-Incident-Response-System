"""Compare two profiling runs of Service 2 and write results/comparison_<old>_<new>.txt.

Implemented by: Adam Yahya

Usage (from asset_service/)::

    python -m asset_service.profiling.compare                  # before vs after
    python -m asset_service.profiling.compare OLD NEW          # any two labels
"""
import json
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent / "results"


def load(label):
    return json.loads((RESULTS / label / "summary.json").read_text())


def change(before, after):
    if not before:
        return "n/a"
    return f"{(after - before) / before * 100:+.1f}%"


def main():
    old, new = (sys.argv[1:3] if len(sys.argv) >= 3 else ("before", "after"))
    before, after = load(old), load(new)
    lines = [f"Service 2 profiling: {old} vs {new} (same workload, same machine)", "",
             f"{'scenario':<10} {old + ' ms/req':>16} {new + ' ms/req':>16} {'change':>9}"]
    for scenario, numbers in before["timing"].items():
        b = numbers["per_request_ms"]
        a = after["timing"][scenario]["per_request_ms"]
        lines.append(f"{scenario:<10} {b:>16.3f} {a:>16.3f} {change(b, a):>9}")
    b_total = sum(n["total_s"] for n in before["timing"].values())
    a_total = sum(n["total_s"] for n in after["timing"].values())
    lines += ["",
              f"{'workload wall time (s)':<30} {b_total:>8.3f} -> {a_total:>8.3f}  "
              f"{change(b_total, a_total)}",
              f"{'cProfile total time (s)':<30} {before['cprofile_total_s']:>8.3f} -> "
              f"{after['cprofile_total_s']:>8.3f}  "
              f"{change(before['cprofile_total_s'], after['cprofile_total_s'])}"]
    for key, label in (("rss_increase_mib", "GET /assets RSS increase"),
                       ("traced_peak_mib", "GET /assets tracemalloc peak")):
        b, a = before["memory"][key], after["memory"][key]
        lines.append(f"{label:<30} {b:>8.2f} -> {a:>8.2f} MiB  {change(b, a)}")
    text = "\n".join(lines) + "\n"
    (RESULTS / f"comparison_{old}_{new}.txt").write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
