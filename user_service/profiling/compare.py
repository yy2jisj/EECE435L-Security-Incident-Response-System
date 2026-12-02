"""Compare two profiling runs of Service 1 and write results/comparison.txt.

Implemented by: Adam Yahya

Usage (from user_service/)::

    python -m user_service.profiling.compare            # before vs after
    python -m user_service.profiling.compare old new    # any two labels
"""
import json
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent / "results"


def load(label):
    return json.loads((RESULTS / label / "summary.json").read_text())


def mem(summary, key):
    return summary["memory"][key]


def change(before, after):
    if not before:
        return "n/a"
    percent = (after - before) / before * 100
    return f"{percent:+.1f}%"


def main():
    old, new = (sys.argv[1:3] if len(sys.argv) >= 3 else ("before", "after"))
    before, after = load(old), load(new)
    lines = [f"Service 1 profiling: {old} vs {new} (same workload, same machine)", "",
             f"{'scenario':<10} {old + ' ms/req':>16} {new + ' ms/req':>16} {'change':>9}"]
    for scenario, numbers in before["timing"].items():
        b = numbers["per_request_ms"]
        a = after["timing"][scenario]["per_request_ms"]
        lines.append(f"{scenario:<10} {b:>16.3f} {a:>16.3f} {change(b, a):>9}")
    b_total = sum(n["total_s"] for n in before["timing"].values())
    a_total = sum(n["total_s"] for n in after["timing"].values())
    lines += ["", f"{'workload wall time (s)':<28} {b_total:>8.3f} -> {a_total:>8.3f}  "
                  f"{change(b_total, a_total)}",
              f"{'cProfile total time (s)':<28} {before['cprofile_total_s']:>8.3f} -> "
              f"{after['cprofile_total_s']:>8.3f}  "
              f"{change(before['cprofile_total_s'], after['cprofile_total_s'])}",
              f"{'GET /users RSS increase':<28} {mem(before, 'rss_increase_mib'):>8.2f} -> "
              f"{mem(after, 'rss_increase_mib'):>8.2f} MiB  "
              f"{change(mem(before, 'rss_increase_mib'), mem(after, 'rss_increase_mib'))}",
              f"{'GET /users tracemalloc peak':<28} {mem(before, 'traced_peak_mib'):>8.2f} -> "
              f"{mem(after, 'traced_peak_mib'):>8.2f} MiB  "
              f"{change(mem(before, 'traced_peak_mib'), mem(after, 'traced_peak_mib'))}"]
    text = "\n".join(lines) + "\n"
    (RESULTS / "comparison.txt").write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
