# Leen Abdallah · Sprint II services 4, 5 and 6

| Service | Enhancement | Operation |
| --- | --- | --- |
| S4 Threat Intelligence | Catalogue caching | GET /leen-abdallah/threats |
| S5 Audit Logs | Runtime error tracking | Unexpected exceptions return a private event reference in X-Event-ID |
| S6 Security Reports | Security data analytics | GET /leen-abdallah/reports/analytics/incidents?days=7 |

## Build, test and profile

Use Python 3.11 or later in a virtual environment. From each of the three service directories run the following commands.

```sh
make install
make clean
make build
make profile
```

Each build.py declares the service metadata and dependencies. The build runs the service’s original regression tests and new pytest fixtures, prints coverage, and verifies the ZIP under target/. Use make test for tests and coverage alone, make package to recreate the ZIP, and make clean to remove generated build output. Extract the ZIP into an empty directory, install requirements.txt and the service’s requirements-container.txt, then initialize the database with python -m database.init_db. For S6 set the source-service URLs shown in compose.yaml. The archive includes the model definitions used by the report calculations.

The profile command runs separate before and after processes against temporary data. S4 reads the same 1,500-indicator catalogue through an authenticated Flask test client. S5 searches 40,000 logs for a date with 40 matches, with and without the calendar-day expression index. S6 compares sorting 60,000 shuffled records with selecting the five largest log IDs. Each process reports 15 timed samples as a median, cumulative cProfile output, per-line time and sampled process RSS. Peak RSS includes the interpreter and fixtures. Read the measured results in evidence/ and the accompanying Word report.

## Docker deployment

Create a private environment file following .env.example with a fresh SECRET_KEY of at least 32 bytes and a valid new ADMIN_PASSWORD. From the repository root, run the following with that environment file. Use a new project name and available EECE_*_HOST_PORT values for isolated demonstrations.

```sh
docker compose --env-file .env -p leen-demo up --build -d --wait reports
docker compose --env-file .env -p leen-demo ps
docker compose --env-file .env -p leen-demo logs threats logs reports
docker compose --env-file .env -p leen-demo stop threats logs reports
docker compose --env-file .env -p leen-demo up -d --wait reports
docker compose --env-file .env -p leen-demo down
```

S4, S5 and S6 listen through Waitress as UID 10001 on container ports 5004–5006. The HTTP health checks use OPTIONS. The backend bridge resolves source services by name. The initializer applies the schema and migrations to the named SQLite volume. Compose down retains that volume.

## Caching

S4 authenticates and authorizes each caller before consulting its process-local cache. X-Cache records MISS, HIT or BYPASS. The single serialized catalogue expires after 60 seconds and has a 2 MiB admission limit. SQLite triggers advance a revision on inserts, updates and deletes in the writer’s transaction. Independent workers compare the committed revision and database identity before reuse. A restored snapshot from the same database can repeat an old revision, so restart the services after restoring a backup. Legacy databases serve uncached reads until schema initialization runs. Set THREAT_CACHE_ENABLED to False in Flask configuration to reproduce the uncached baseline.

## Error tracking

S5 logs one structured JSON event per unexpected exception. The service records the environment, endpoint name, exception class, file basenames, functions, line numbers and a random event ID. The caller sees a generic HTTP 500 and the matching X-Event-ID header. Request values, exception text, headers and local variables are excluded from the event. Expected client errors and temporary database failures use the normal JSON error envelope. Set APP_ENV to identify the deployment. Set SENTRY_DSN in the runtime environment to enable Sentry delivery. Without a DSN the structured local log remains available. The SDK envelope tests use an in-memory transport.

## Security analytics

Administrators and auditors can request an inclusive UTC window ending on end (YYYY-MM-DD, defaults to today). days defaults to 7 and accepts 1–90. S6 forwards the caller’s token to S3 and aggregates incident creation dates. The result contains zero-filled daily openings, counts for every severity, the number of distinct affected assets and the five most frequently affected assets. Ties use ascending asset ID. Missing or malformed required upstream data returns 503. These are counts of incident openings. Large histories still require one complete upstream incident list.

## Postman demonstrations

Import the Leen Sprint II collection from postman/. Use a disposable Compose database. Sign in as an administrator and a regular user and keep their tokens in private environment variables adminToken and regularToken. Set threatBase, logBase and reportBase to the published loopback addresses. Create a test incident in S3 to give the analytics window data. The catalogue sequence adds a uniquely named indicator, warms the cache, updates it, verifies the new severity and deletes that indicator.

For the controlled 500 and 503 requests, export the disposable deployment’s SECRET_KEY in two local shells. Set APP_ENV=sprint2-demo and leave SENTRY_DSN empty for local capture. Start the following from the repository root with the virtual environment active.

```sh
python -m tools.demo_service_faults 500 --port 24720
python -m tools.demo_service_faults 503 --port 24721
```

The first fixture uses an isolated empty SQLite database. Its missing schema produces an unexpected internal error. The second points to a database under an absent directory and produces a temporary dependency failure. Both fixtures bind to loopback and use the same service handlers as Compose. The collection also demonstrates invalid input (400), missing credentials (401), a role denial (403) and a missing resource (404). Run the complete collection in order in Postman or with Newman.

```sh
newman run "postman/Leen Sprint II.postman_collection.json" -e private-environment.json
```

The evidence directory contains outputs from the local execution. The requests and responses exclude authentication headers. The report places the screenshots alongside their explanations.
