# Service 2 – Performance, memory and coverage profiling (Sprint II, requirement 4)

Implemented by: Adam Yahya

The before/after numbers come from `results/before/`, `results/after/` and
`results/comparison_before_after.txt`, produced by the scripts in this folder on the machine
in `results/*/environment.txt` (Apple arm64, 10 cores, 24 GiB, Python 3.14.2,
Flask 3.1.3, SQLite 3.50.4). The machine was shared with other applications, so
small differences (a few percent) are noise; `before` and `after` were run
back to back in one session to keep them comparable.

## How to reproduce

```bash
cd asset_service
PROFILE_TARGET=baseline PROFILE_REPEATS=7 make profile LABEL=before   # frozen Sprint I code (sprint1_baseline/)
PROFILE_REPEATS=7 make profile LABEL=after          # Sprint II code, no extra indexes
python -m asset_service.profiling.compare before after
make coverage                                       # coverage.py report + HTML
```

`sprint1_baseline/` is a copy of the Sprint I views and repository (same logic,
shorter docstrings and no `__main__` block), kept only so "before" can be re-measured
next to "after" (it is not used by the service).

## Workload (`workload.py`)

The profilers run the **real Service 2 views** through Flask's test client on a
dedicated database (`target/profiling/profile.db`, never the demonstration
database): 5 000 assets, 5 000 incidents, 5 000 vulnerabilities, 50 owners,
fixed seed 435. Tokens are signed with Service 1's code.

| Scenario | Requests | What it does |
|---|---|---|
| `detail` | 300 | `GET /assets/<id>` (asset + related incidents + vulnerabilities) |
| `search` | 60 | type+criticality, exact IP, name text, department text |
| `create` | 100 | valid `POST /assets` (201) |
| `update` | 100 | `PUT /assets/<id>` (200) |
| `reject` | 100 | invalid `POST /assets` (400) |
| `list` | 5 | `GET /assets` returning all 5 100 assets |

Timing is the median of 7 runs on freshly built databases. Memory is measured
first, in a fresh process. The
extra indexes are **absent** for `before` and `after`, so those two runs show the
three optimizations only.

## Tools

| Tool | Output | Used for |
|---|---|---|
| `cProfile` + `pstats` | `cprofile.txt` | functions with the most total and own time |
| `line_profiler` 5.1 | `line_profile.txt` | expensive lines in the views, repository, `authenticate`, `log_event` |
| `memory_profiler` 0.61 + `tracemalloc` | `memory.txt` | RSS peak and line-by-line memory of `GET /assets`; exact Python allocation peak |
| SQLite `EXPLAIN QUERY PLAN` | `query_plans.txt` | whether lookups use an index |
| `coverage.py` 7.17 | `make coverage`, PyBuilder `target/reports/` | statements and branches exercised by the pytest suite |

## What the "before" profile showed

* **cProfile:** the 665 requests opened **2 430 SQLite connections** (3.7 per
  request). `Connection.close` took **0.265 s** (2 430 calls, 109 µs each: in
  WAL mode closing the last connection checkpoints and removes the WAL file) and
  `sqlite3.connect` another 0.143 s. Together with `execute` (0.638 s) the
  database layer was most of the 1.65 s.
* **line_profiler:** in `get_asset` the three reads (`get_by_id`,
  `get_incidents`, `get_vulnerabilities`) took almost all of its 0.51 s, each
  on its own connection. `add_asset` and `update_asset` made four to five
  connections each: owner check, insert/update, read-back, audit log, and
  `update_asset` read the asset twice.
* **EXPLAIN QUERY PLAN:** `incidents WHERE asset_id = ?` and the equality
  searches were full table scans (`before/query_plans.txt`); that is addressed
  by the indexing enhancement, not by these optimizations.
* **memory_profiler / tracemalloc:** one `GET /assets` of 5 100 assets raised
  RSS by about 7.4 MiB and peaked at 7.9 MiB of Python allocations; the memory
  is the row dictionaries and the JSON text, not a leak.

## The three optimizations

| # | Opportunity (evidence) | Change | Where |
|---|---|---|---|
| 1 | `GET /assets/<id>` used 3 connections for 3 reads (line profile, cProfile connection count) | `repository.get_detail` reads asset, incidents and vulnerabilities on **one** connection | `repository.py`, `get_asset` |
| 2 | create/update used 4–5 connections each, including a separate one for the audit entry | one transaction per write: check, write, `log_event(..., conn)`, read-back share a connection; the audit entry now commits or rolls back with the change | `add_asset`, `update_asset`, `delete_asset` |
| 3 | JSON serialisation of the 5 100-asset list sorted every object's keys | `app.json.sort_keys = False` (keys keep their natural order) | `app.py` |

## Results (same workload, same machine, `comparison_before_after.txt`)

| Scenario | before ms/request | after ms/request | change |
|---|---|---|---|
| detail | 2.143 | 1.294 | **−39.6 %** |
| search | 1.914 | 1.852 | −3.2 % (not targeted: noise) |
| create | 2.711 | 1.240 | **−54.3 %** |
| update | 2.573 | 1.241 | **−51.8 %** |
| reject | 0.544 | 0.538 | −1.1 % (not targeted: noise) |
| list | 22.143 | 19.762 | −10.8 % (optimization 3; an in-process A/B of `sort_keys` alone gave about −9 %) |
| whole workload | 1.451 s | 0.900 s | **−38.0 %** |
| cProfile total | 1.646 s | 1.073 s | −34.8 % |

After: connections opened fell from 2 430 to **1 230**, `close` from 0.265 s to
0.156 s, `connect` from 0.143 s to 0.079 s. **Memory did not change**
(RSS increase 7.41 → 7.33 MiB, tracemalloc peak 7.90 MiB both times): none of
the optimizations targets memory, and the difference is noise. Search and
reject paths were not touched.

Limits: the remaining connections are one per request in the shared
`authenticate` (Sprint I `common/auth.py`, not changed in Sprint II) plus the
transaction. A single-process test client was used, not concurrent load.

## Enhancement: database indexing

`asset_service/indexing.py` creates three indexes: `assets(ip_address)`,
`incidents(asset_id)` and `vulnerabilities(asset_id)`. `tests/test_indexing.py`
checks with `EXPLAIN QUERY PLAN` that each of these queries is a table scan
without its index and an index search with it, and that results do not change.
`LIKE '%text%'` searches cannot use an index.

## Coverage

`make coverage` / `pyb`: the pytest suite, branch coverage reported by coverage.py
(`target/reports/coverage.txt`, HTML in `target/coverage-html/`).
