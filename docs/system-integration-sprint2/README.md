# Sprint II Docker Compose integration

The root Compose file runs the nine existing Flask applications on one Docker bridge. It uses the merged Sprint II Dockerfiles for S3, S8 and S9. The six remaining applications use a shared, non-root compatibility image built from the existing service source. The compatibility image provides runnable deployment coverage while the service owners prepare their individual Sprint II delivery.

## Service inventory

All applications read the same SQLite file and validate S1-issued HS256 bearer tokens against the shared user table and signing key. Python 3.11, Flask, PyJWT, requests and python-dotenv come from the repository requirements. Waitress 3.0.2 serves each app with one process.

| Service and Compose DNS | Source and WSGI entry point | Container and default host port | Runtime dependency | Health and packaging |
| --- | --- | ---: | --- | --- |
| S1 Users and Identity, `users` | `user_service/app.py`, `user_service.app:app` | 5001 | Shared user and audit rows | OPTIONS on `/users/login/AdamYahya`. Compatibility image. |
| S2 Asset Management, `assets` | `asset_service/app.py`, `asset_service.app:app` | 5002 | Shared users, incidents and vulnerabilities for owner checks and linked records | OPTIONS on `/assets/AdamYahya`. Compatibility image. |
| S3 Incident Management, `incidents` | `incident_service/app.py`, `incident_service.app:app` | 5003 | S1 HTTP directory for analyst validation. Shared database links users/assets, and assignment writes the S8 notification and audit entries transactionally. | Existing GET readiness checks SQLite and S1. GET liveness checks the app. Dedicated Sprint II image. |
| S4 Threat Intelligence, `threats` | `threat_service/app.py`, `threat_service.app:app` | 5004 | Shared threat and audit rows | OPTIONS on `/leen-abdallah/threats`. Compatibility image. |
| S5 Audit Logs, `logs` | `log_service/app.py`, `log_service.app:app` | 5005 | Shared users and audit rows written by the services | OPTIONS on `/leen-abdallah/logs`. Compatibility image. |
| S6 Security Reports, `reports` | `report_service/app.py`, `report_service.app:app` | 5006 | HTTP to S1, S2, S3, S4, S5 and S7. Shared DB for authentication. Imports existing status and severity constants from service model modules. | OPTIONS on `/leen-abdallah/reports/summary`. Compatibility image. |
| S7 Vulnerabilities, `vulnerabilities` | `vulnerability_service/app.py`, `vulnerability_service.app:app` | 5007 | Shared assets, vulnerability and audit rows | OPTIONS on `/vulnerabilities/AdamYahya`. Compatibility image. |
| S8 Notifications, `notifications` | `notification_service/app.py`, `notification_service.app:app` | 5008 | Shared notifications, users and audit rows. SQLite 3.35 or later. | Existing OPTIONS listener check. Dedicated Sprint II image. |
| S9 Security Playbooks, `playbooks` | `playbook_service/app.py`, `playbook_service.app:app` | 5009 | S3 HTTP incident authorization for recommendations. Shared playbook, action, history and audit rows. | Existing OPTIONS listener check. Dedicated Sprint II image. |

The audited `sprint2` baseline is `c2d5bda`. It includes S3/S8/S9 PRs #16, #17 and #18. Adam's S1/S2/S7 implementation is present through PR #9 and its integrated follow-up work. Leen's S4/S5/S6 code is present through PRs #7, #10 and #8, and the latest integrated screenshot change is PR #15. The fetched teammate refs and open PR list contained no owner-provided Sprint II Dockerfiles for S1/S2/S4/S5/S6/S7. The same refs did not supply their assigned secure configuration, database indexing, API versioning, caching, error tracking or analytics enhancements. No teammate refs were merged for this integration.

## Run locally

Use Docker Engine with Compose v2 or a later Compose release that supports health-gated dependencies and `up --wait`. From the repository root, copy `.env.example` to the ignored `.env` if it does not exist. Review an existing file before changing it. Generate fresh private values for `SECRET_KEY` and `ADMIN_PASSWORD`, then save them locally. For example, `python -c "import secrets; print(secrets.token_hex(32))"` produces a suitable signing key. Follow S1 password rules and choose a new administrator password.

```sh
docker compose config --quiet
docker compose up --build -d --wait
docker compose ps --all
docker compose logs --no-color db-init
```

The nine API ports bind to `127.0.0.1`. Change individual `EECE_*_HOST_PORT` values for host conflicts. Internal ports stay 5001–5009 regardless of host mappings. The existing Postman collection uses the default ports. Container clients use Docker peer names such as `http://users:5001` and `http://incidents:5003`. The six `*_SERVICE_URL` settings in the example control the actual upstream HTTP calls. Keep their Docker DNS defaults inside this stack. Service configuration and stand-alone start commands retain their existing defaults outside Compose.

The `backend` bridge carries internal HTTP traffic. No database port is published. In this local lab, in-network HTTP is plaintext and the Docker daemon is trusted. Docker users with inspection privileges can see injected runtime environment values. Use `docker compose config --quiet` or `--services` when capturing output so expanded secrets stay private.

## SQLite, startup and runtime health

The project-scoped `sqlite` volume is mounted at `/data` in every container. `EECE_DB_PATH` selects a filename directly under `/data`. Containers run as UID/GID 10001. The one-shot `db-init` job validates the secrets and SQLite version, takes a volume lock, and runs the existing schema creation and migrations. Application containers wait for the job to exit successfully. The existing administrator stays intact on repeated initialization. Changing `ADMIN_PASSWORD` in the environment does not rotate an existing account. The application containers receive the signing key and database path, while the seed password stays with the initializer.

SQLite uses WAL and its matching journal files stay in the same local named volume. The shared connection helper enables foreign keys and sets a ten-second busy timeout. Reads can proceed during a write transaction, and SQLite serializes writers. Use this setup on a single Docker host with a local volume. Back up an existing database and stop applications before planned schema upgrades. Avoid copying a live main database file without a SQLite-aware backup or including its pending WAL data. If a preexisting volume has incompatible ownership, resolve ownership on a verified backup or during a controlled maintenance window.

Reports start after their six sources are healthy. Incidents wait for the Users listener and Playbooks wait for Incident readiness. S3's readiness probe checks that SQLite has the required schema and that the S1 authentication route responds. The S3 liveness route continues serving when S1 is down. All other health checks are basic HTTP listener probes. They can remain healthy during an upstream outage, while dependent requests return 503. Compose startup gates do not automatically restart unhealthy containers or cascade restarts after a dependency recovers.

S8 defaults to 30 creates and 60 searches per account per 60 seconds. The template exposes both windows and the active-user bound. One Waitress process shares state across its threads. Restarts clear counters and database records persist.

## Exercise the deployment

Install the repository Python requirements for the verification client. From the root:

```sh
python deploy/verify_integration.py
```

The script creates its own random Compose project, generates disposable credentials and obtains isolated loopback port mappings. It registers S1 identities, creates an S2 asset, opens and assigns an S3 incident, and retrieves and reads the related S8 notification. It creates an S9 catalog and action, then verifies rank, reasons, visibility and read-only behavior. It creates a synthetic S4 indicator and S7 finding, checks S5 audit records, and obtains S6 summary, vulnerability and activity reports.

The script stops S1 and S3 separately, checks dependency responses and recovers both services. It tests S8 quotas with a two-create window, including a separate account and an assignment notification during throttling. It compares SQLite fingerprints around repeated initialization and successful recommendations. It restarts and recreates S8 and verifies persistence after a full `down` and `up --build` without removing the volume in between. At exit it removes only its verified disposable volume, unless `--keep-volume` is supplied.

For a normal local shutdown, use `docker compose down`. That preserves the SQLite volume. Use `docker compose stop` and `docker compose start` for an existing container set, and `docker compose restart notifications` to restart S8. Use `docker compose ps --all`, `docker compose port users 5001` and `docker compose logs --no-color` to diagnose runtime issues.

| Symptom | Check |
| --- | --- |
| Config rejects a required variable | Copy the template and set both private values in the local environment. |
| Initializer exits nonzero | Inspect only `db-init` logs. Check the /data path, Docker volume ownership, credentials, and schema compatibility. |
| Host port is already bound | Adjust the relevant `EECE_*_HOST_PORT` and corresponding Postman base URL. |
| S3 is live with readiness 503 | Check S1's listener and SQLite readiness details. |
| S6 or S9 returns 503 | Check its peer service, Docker DNS and configured URL. For S6, also confirm the caller has a report role. |
| S8 returns 429 | Wait for `Retry-After` using the same account and operation. |

## Recorded results

The verifier built four runtime images, started all nine APIs and passed 69 HTTP checks. The expected failure cases included two throttles, one incident-access denial and five dependency-related 503 responses. SQLite 3.46.1 remained in WAL mode and passed its integrity checks after full stack recreation. Both the integrated user workflow and the repeated initializer preserved the expected data.

## Handoff

For Adam's independent system testing, use the Compose file, environment template and isolated verifier above. The test fixture is generated at runtime and contains no deployment credentials. For Leen's combined report, use [System Integration Sprint II](System-Integration-Sprint-II.docx). The [evidence index](evidence/README.md) identifies the execution logs and screenshots. GitHub history screenshots await authorization to publish this branch.
