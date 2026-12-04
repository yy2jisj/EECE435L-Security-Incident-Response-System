# Service 2 – Sprint II: engineering work and database indexing

Implemented by Adam Yahya. The Sprint I API (`docs/service2_api.md`) keeps working
unchanged. This file describes what Sprint II adds.

| Requirement | Where |
|---|---|
| 1. PyBuilder and Makefile | `asset_service/build.py`, `asset_service/Makefile` |
| 2. Pytest | `asset_service/tests/`, `asset_service/pytest.ini` |
| 3. Docker | `asset_service/Dockerfile`, `Dockerfile.dockerignore`, `compose.yaml`, `docker/`, `.env.service2.example` |
| 4. Profiling | `asset_service/profiling/` (analysis in `profiling/README.md`) |
| 5. HTTP status codes | `asset_service/errors.py` (table below) |
| 6. Enhancement: database indexing | `asset_service/indexing.py`, `tests/test_indexing.py` |

## Commands (run from `asset_service/`)

| Command | Purpose |
|---|---|
| `make help` | list every target (also plain `make`) |
| `make venv` | create `../.venv` if it is missing |
| `make install` / `make install-dev` | runtime dependencies / plus build, test and profiling tools |
| `make lint` | flake8 through PyBuilder |
| `make test` | pytest on temporary databases |
| `make coverage` | coverage report + `target/coverage-html/` |
| `make build` | full PyBuilder build: clean, flake8, pytest with coverage, sdist and wheel |
| `make package` | sdist and wheel only |
| `make profile LABEL=after` | CPU, line and memory profiling and query plans |
| `make init-db` | create the Sprint II demo database |
| `make indexes` | create the indexes in the demo database |
| `make run` | local server on 5002 using `database/service2_sprint2.db`, with the indexes |
| `make demo` | the servers the Postman folder **Service 2 – Sprint II** needs |
| `make docker-build` | image `service2-assets:2.0.0` |
| `make compose-up`, `compose-ps`, `compose-down` | start, inspect and stop the container |
| `make clean` | remove build output and caches |

Local runs and tests never use `database/security_incident.db`, so the Sprint I
demonstration data is not changed.

## PyBuilder build (requirement 1)

`build.py` holds the project metadata, the dependencies and the build tasks. The
default build runs `clean`, `analyze` (flake8, a failure breaks the build),
`run_unit_tests` (pytest under coverage) and `publish` (sdist and wheel). Because
Service 2 imports the shared `common/` and `database/` packages, the
`stage_sources` task copies them next to the service so the wheel is complete.
No database file is packaged. Reports are written to `target/reports/`.

## Tests (requirement 2)

110 tests, all on temporary databases.

| File | What it covers |
|---|---|
| `tests/test_assets_api.py` | the Sprint I routes: CRUD, search, access control |
| `tests/test_models.py` | field validation in the `Asset` model |
| `tests/test_errors.py` | every HTTP status code and what the error bodies hide |
| `tests/test_indexing.py` | the indexes exist, the planner uses them, results do not change |
| `tests/test_optimizations.py` | regression tests for the three profiling optimizations |

Branch coverage is 93.5 %. Most of the uncovered lines are the command-line entry
point of `indexing.py`.

## Docker (requirement 3)

Copy `.env.service2.example` to `.env.service2`, replace the values, then run
`make compose-up`.

* **Image:** two-stage `python:3.12-alpine` build, run by gunicorn (2 workers) as
  the non-root user `service2`.
* **Ports:** host 8002 to container 5002 (`SERVICE2_HOST_PORT` changes the host
  side).
* **Data:** the SQLite file lives on the volume `service2-assets-data`, which
  `make compose-down` keeps.
* **Network:** `security-incident-net`, shared with Service 1's Compose project.
  `make compose-up` creates it if it is missing.
* **Start-up:** the entrypoint refuses to start without `SECRET_KEY` and
  `ADMIN_PASSWORD`, creates or upgrades the database, then creates the indexes.
* **Health check:** every 15 s `docker/healthcheck.py` calls a protected route
  without a token and expects `401`, which shows that gunicorn, Flask and
  authentication are running. It does not check the database.

Container logs: `docker logs service2-assets`.

## Profiling (requirement 4)

The full method and results are in `asset_service/profiling/README.md`. To
re-measure:

```bash
PROFILE_TARGET=baseline PROFILE_REPEATS=7 make profile LABEL=before
```

```bash
PROFILE_REPEATS=7 make profile LABEL=after
```

```bash
PYTHONPATH=.. ../.venv/bin/python -m asset_service.profiling.compare before after
```

Three optimizations came out of the "before" profile:

1. `GET /assets/{asset_id}` reads the asset, its incidents and its
   vulnerabilities on one database connection instead of three.
2. Create, update and delete each run in one transaction, including the audit
   entry, which now commits or rolls back with the change.
3. JSON keys are no longer sorted (`app.json.sort_keys = False`).

| Scenario | Before (ms/request) | After (ms/request) | Change |
|---|---|---|---|
| detail | 2.143 | 1.294 | −39.6 % |
| create | 2.711 | 1.240 | −54.3 % |
| update | 2.573 | 1.241 | −51.8 % |
| list (5 100 assets) | 22.143 | 19.762 | −10.8 % |
| search (not targeted) | 1.914 | 1.852 | −3.2 % |
| reject (not targeted) | 0.544 | 0.538 | −1.1 % |
| whole workload | 1.451 s | 0.900 s | −38.0 % |

Memory use did not change; none of the optimizations targets it. The load was a
single-process test client, not concurrent requests.

## HTTP status codes (requirement 5)

Every error uses one body shape: `{"status": "error", "message": "..."}`. 500
and unavailable-database 503 answers also include an `error_id` that matches a
line in the service log.

| Code | Meaning in Service 2 | Example |
|---|---|---|
| 400 | Invalid input: missing or unknown field, malformed JSON, bad or too long id, rule broken | `ip_address is not a valid IP address` |
| 401 | Not authenticated: no, invalid or expired token. Sent with `WWW-Authenticate: Bearer realm="service2"` | `Token has expired, please log in again` |
| 403 | Authenticated but not allowed: role or suspended account | `User does not have permission to perform this operation` |
| 404 | Resource or route does not exist | `Asset not found` |
| 405 | Route exists, method does not | `Method not allowed for this endpoint` |
| 409 | Delete of an asset that incidents or vulnerabilities still refer to | `Asset is still referenced by incidents or vulnerabilities and cannot be deleted` |
| 413 | Body larger than 64 KiB | `The data value transmitted exceeds the capacity limit.` |
| 500 | Unexpected error in the code | `Internal server error. The problem was logged; quote the error_id if you report it.` |
| 503 | Database cannot be opened or is locked (`Retry-After: 30`) | `The asset database is temporarily unavailable. Please try again shortly.` |

**Unexpected errors.** The client gets only the generic message and an
`error_id`, never the exception text, stack trace, SQL or file paths. The full
traceback is logged under the same `error_id`. `sqlite3.OperationalError` is a
503 only when it means the database is unavailable (cannot open, locked,
read-only, disk full or disk I/O error). Other database errors are programming
errors and stay 500.

**Demonstrating 500 and 503.** `make demo` starts Service 1 on 5041 and Service 2
on 5042 (normal), 5043 (fault injection on, for 500) and 5044 (database missing,
for 503). Then run the Postman folder **Service 2 – Sprint II** in order. The
route `GET /assets/diagnostics/fault/AdamYahya` answers 404 unless
`SERVICE2_FAULT_INJECTION=1`.

## Database indexing (requirement 6)

| Index | Column | Query it serves |
|---|---|---|
| `idx_assets_ip_address` | `assets(ip_address)` | search by exact IP address |
| `idx_incidents_asset` | `incidents(asset_id)` | related incidents in Get Asset |
| `idx_vulnerabilities_asset` | `vulnerabilities(asset_id)` | related vulnerabilities in Get Asset |

```bash
make indexes
```

To remove them again:

```bash
PYTHONPATH=.. DB_PATH=../database/service2_sprint2.db ../.venv/bin/python -m asset_service.indexing --drop
```

* Creating the indexes is safe to repeat, and `ANALYZE` refreshes the planner
  statistics afterwards.
* They are kept out of `database/schema.sql` so they can be created, measured and
  dropped on their own.
* `tests/test_indexing.py` uses `EXPLAIN QUERY PLAN` to show that each query scans
  the table without its index and searches the index with it.
* **Rejected after measuring:** `criticality_level`, `status` and
  `(asset_type, criticality_level)`. Each value matches a large share of the rows,
  so the queries did not get faster while every write would have to maintain the
  index.
* **Limitation:** the partial-text searches on name and department
  (`LIKE '%text%'`) cannot use these indexes and remain table scans.

The profiling results above were measured without the indexes, so they show the
effect of the three code optimizations only.

## Configuration and secrets

| Variable | Used for | Default |
|---|---|---|
| `SECRET_KEY` | checking JWTs; must be the same value as Service 1 | from `.env` |
| `ADMIN_PASSWORD` | password of the seeded admin on first start | from `.env` |
| `DB_PATH` | SQLite file | `database/security_incident.db` |
| `SERVICE2_PORT` | dev server port | `5002` |
| `SERVICE2_HOST_PORT` | host port used by Compose | `8002` |
| `SERVICE2_FAULT_INJECTION` | enables the 500 demonstration route | off |

The Docker image contains no secret. The container reads them from
`asset_service/.env.service2`, which is git-ignored.
