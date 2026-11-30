# Service 3 Sprint II

This section covers Incident Management for EECE435L, Fall 2026–2027. The implementation starts at Sprint I commit `c29697364d35ea8c2a1bb4fb739ca804d5dc748b` and keeps the existing incident, assignment, lifecycle, and note APIs. Youssef Al Hajj Youness owns the S3 work.

## Build and package

From `incident_service/` in an activated Python 3.11 environment with GNU Make:

```sh
make install
pyb --list-tasks
make clean build
make test
make package
python -m zipfile -t target/eece435l-incident-service-2.0.0.zip
python -m zipfile -l target/eece435l-incident-service-2.0.0.zip
```

| Target | Operation |
| --- | --- |
| `install` | Installs the shared runtime, S3 container server, and pinned build/test/profiling tools into the active environment. |
| `build` | Runs the Service 3 tests, packages the required runtime sources, and verifies the archive. |
| `test` | Runs the root `tests/test_incident*.py` files with the project fixture import path. |
| `package` | Writes the S3 archive to `target/` and checks its entries. |
| `clean` | Removes PyBuilder’s generated `target/` directory. |

The archive can be unpacked into a local deployment directory. Install `requirements.txt` and `incident_service/requirements-container.txt` there and use `python -m flask --app incident_service.app routes` to inspect the application. Provide the runtime environment and initialize a separate test database before using the routes.

## Tests and coverage

Run from the repository root with the development dependencies installed. The suite uses isolated SQLite databases and ephemeral loopback endpoints.

```sh
python -m pytest -q -p no:cacheprovider -o pythonpath=tests tests/test_incident_api.py tests/test_incident_errors.py tests/test_incident_health.py
python -m coverage run --branch --source=incident_service --omit='*/build.py,*/profile_s3.py' -m pytest -q -p no:cacheprovider -o pythonpath=tests
python -m coverage report -m
```

The original Sprint I Postman contract test still checks the six original S3 business routes and executes their requests. The two explicitly named operator endpoints are tested in `tests/test_incident_health.py` and the added Postman folder. The full suite verifies the S1 assignment call, rollback on notification failure, audit records, and S6 report consumption.

## Profiling

Run from the repository root. Use the same profiling script against an archived Sprint I source snapshot to reproduce the before measurements.

```sh
python -m incident_service.profile_s3 --output /path/to/output
```

The workload seeds 600 accounts, 800 incidents, and 400 notes on one incident. Two warm-up batches precede seven timed batches of 24 requests per scenario. Three independent RSS samples use a 10 ms polling interval. The script writes raw timings, cProfile call counts, line timings, and memory profiles. Loopback S1 is the unmodified application. The S3 client runs inside the process to measure application work without an additional S3 network hop.

## Run the isolated Docker and Postman demonstration

From the repository root, provide the path to a local Postman CLI binary. Use an output directory outside the repository.

```sh
docker build --progress=plain -f incident_service/Dockerfile -t eece435l-s3-sprint2:local .
PYTHONPATH=. python docs/s3-sprint2/verify_deployment.py --postman /path/to/postman --output /path/to/output
```

The harness starts S3 and the unchanged S1 application on an isolated Docker network. It initializes one named SQLite volume, injects short-lived demo credentials, binds the service ports to loopback, and seeds one S2 asset row. It uses real S1 login and analyst validation. It then runs the four S3 folders from the shared Postman collection, verifies notification and audit rows directly in SQLite, stops and starts S3, and verifies the persisted incident. The controlled `500` uses a disposable loopback S3 process and a separate database with an injected repository error. The harness removes the temporary environment and deployment resources.

The S3 container uses port `5003`, a runtime `SECRET_KEY`, environment-configurable `USERS_SERVICE_URL`, and a persistent directory for `DB_PATH` and SQLite WAL files. The image readiness check polls the local readiness endpoint. A future single-host Compose deployment can use the same image, a shared SQLite volume, and the S1 service name on the internal network.

## Operator probes

Both routes are public, return JSON, and disable caching. Their responses expose only coarse dependency state.

| Route | Meaning |
| --- | --- |
| `GET /Youssef-Al-Hajj-Youness/incidents/health/live` | HTTP 200 confirms that S3 can serve a request. This probe makes no dependency calls. |
| `GET /Youssef-Al-Hajj-Youness/incidents/health/ready` | HTTP 200 means the existing database schema is reachable and the S1 login route responds to a bounded HTTP OPTIONS probe. HTTP 503 identifies whichever dependency failed. |

Use liveness to diagnose the S3 process and readiness to gate traffic. Inspect SQLite access or S1 connectivity when readiness is 503 and liveness is 200. The SQLite probe verifies open and schema access without creating a file or writing data. S1 OPTIONS verifies route reachability without logging in or generating audit records. The readiness request waits at most 1.5 seconds for the shared S1 probe, including DNS resolution. End-to-end assignment and login are verified separately.

Known SQLite I/O, open, lock, capacity, and read-only failures return a generic `503` from S3. Unexpected exceptions keep the generic `500` response and server-side logging. The assignment optimization fetches incident metadata during authorization and write decisions, and loads investigation notes when the response needs them.

## Report and evidence

- [Word report section](S3-Sprint-II.docx) for incorporation into the team report.
- [Execution evidence](evidence/) with raw outputs, profiling reports, and captured output views.
- The existing Sprint I GitHub history and local S3 implementation history are included. The Sprint II GitHub history screenshot awaits authorized publication.
