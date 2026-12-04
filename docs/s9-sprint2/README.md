# Service 9 Sprint II

Youssef Al Hajj Youness implemented the Security Playbooks enhancements on the Sprint II integration baseline `c0d18408f8e082da640106eeae6181f5a3474631`. S9 retains its six Sprint I routes, action ordering, state transitions, assignment rules, audit records, and deletion history.

## Build and test

From `playbook_service/` in Python 3.11 with GNU Make:

```sh
make install
pyb --list-tasks
make clean build test package
python -m zipfile -t target/eece435l-playbook-service-2.0.0.zip
python -m zipfile -l target/eece435l-playbook-service-2.0.0.zip
python -m zipfile -e target/eece435l-playbook-service-2.0.0.zip /tmp/s9-package
cd /tmp/s9-package
python -m flask --app playbook_service.app routes
```

| Target | Operation |
| --- | --- |
| `install` | Install the repository runtime requirements, Waitress, and pinned S9 build, test, and profiling tools. |
| `build` | Run the S9 tests and create and validate the source ZIP. |
| `test` | Run the S9-specific Pytest files with the existing test layout. |
| `clean` | Remove PyBuilder target output. |
| `package` | Package S9, required shared modules, SQLite schema and runtime dependency specifications. |

Run regression and coverage from the repository root after installing dependencies.

```sh
python -m coverage run --branch --source=playbook_service --omit='*/build.py,*/profile_s9.py' -m pytest -q -p no:cacheprovider -o pythonpath=tests
python -m coverage report -m
python -m coverage json -o /tmp/s9-coverage.json
```

S9 tests use isolated temporary databases. Recommendation tests run S3 over loopback and exercise its real visibility rules, including whether an analyst is assigned to the incident.

## Recommendation API

`GET /Youssef-Al-Hajj-Youness/playbooks/recommendations/{incident_id}` requires a bearer JWT. S9 allows the existing playbook read roles: administrator, analyst, and auditor. S9 forwards the same authorization to S3, whose incident detail lookup enforces the current incident access rules. The caller's role and incident assignment therefore affect visibility exactly as they do in S3. The only incident data returned by S9 are the identifier, category and severity.

A playbook is eligible when its existing incident category matches after case folding and whitespace normalization, and its existing severity is zero or one level away from the incident. The order is Low, Medium, High, Critical. Exact severity ranks first, then nearer severity, then higher severity when equally close, then ascending playbook ID. Each match includes the rank, severity distance, and reasons. Missing or unsupported matching metadata is excluded. An authorized incident with no eligible playbook returns HTTP 200 with an empty array. The ranking is a deterministic heuristic.

Recommendations read incident and playbook metadata. They do not execute actions or update the incident, playbook, response actions, or history. S9 waits up to the shared client timeout of five seconds for S3 and denies access if S3 denies it. Timeouts, unexpected dependency statuses, and malformed successful responses return a generic 503. S9 honors an upstream denial of a missing record for restricted roles, so the endpoint does not disclose whether an inaccessible incident exists. Only privileged callers receive 404 for a missing incident.

## Profiling

Run these from the root of an isolated release checkout, or save output outside the checkout.

```sh
python -m playbook_service.profile_s9 --output /tmp/s9-existing
python -m playbook_service.profile_s9 --mode recommendations --output /tmp/s9-recommendations
```

Copy the exact profiler into an archive of the integrated baseline and run the first command under the same Linux, Python and SQLite environment for the comparison. The harness seeds 48 playbooks, 160 actions, 3,200 history records and four incidents. Each case has two warm-up batches, nine timed batches of 16 calls and three peak process RSS runs sampled every 10 ms. SQLite trace counts come from one warmed call. The serialization case passes preloaded detail to the shared JSON helper. The recommendation case uses the real S3 app over loopback and reports the S3 and S9 SQLite operations together.

The optimization uses summary-only lookup for action addition and playbook deletion. A no-op status update returns the action already read inside its transaction. Ordered detail and history responses stay available through the existing detail route.

## Docker and official Postman CLI

From the repository root, build the two service images and run the disposable validation harness.

```sh
docker build --progress=plain -f playbook_service/Dockerfile -t eece435l-s9-sprint2:local .
docker build --progress=plain -f incident_service/Dockerfile -t eece435l-s9-s3-integration:local .
PYTHONPATH=. python docs/s9-sprint2/verify_deployment.py --postman /path/to/postman --output /tmp/s9-demo
```

The harness creates an isolated Docker network and SQLite volume, injects disposable credentials, and binds host ports to loopback. S1 registers users and logs them in. S3 receives incident create and assignment requests. S9 handles playbook and recommendation requests. The harness compares repeated recommendation bodies and digests of business and audit rows, validates deletion history, exercises a controlled 500 and actual SQLite and S3 outages, and verifies persistence after restart.

The S9 image uses Waitress, UID 10001 and container port 5009. Inject `SECRET_KEY` and set `INCIDENTS_SERVICE_URL` to the S3 address with port 5003. Mount writable persistent storage at `/data` and use the shared `DB_PATH` (default `/data/security_incident.db`). Its OPTIONS probe checks the HTTP listener. S9, S3 and S1 were validated together in the isolated Docker harness.

## Report and evidence

- [Word report](S9-Sprint-II.docx)
- [Execution evidence](evidence/README.md)

GitHub history screenshots await publication approval.
