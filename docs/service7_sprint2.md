# Service 7 – Sprint II: engineering work and remediation recommendations

Implemented by Adam Yahya. The Sprint I API (`docs/service7_api.md`) keeps working
unchanged. This file describes what Sprint II adds.

| Requirement | Where |
|---|---|
| 1. PyBuilder and Makefile | `vulnerability_service/build.py`, `Makefile` |
| 2. Pytest | `vulnerability_service/tests/`, `pytest.ini` |
| 3. Docker | `vulnerability_service/Dockerfile`, `Dockerfile.dockerignore`, `compose.yaml`, `docker/`, `.env.service7.example` |
| 4. Profiling | `vulnerability_service/profiling/` (analysis in `profiling/README.md`) |
| 5. HTTP status codes | `vulnerability_service/errors.py` (table below) |
| 6. Enhancement: Security Response Recommendation | `vulnerability_service/recommendation.py`, two routes in `app.py`, `tests/test_recommendation.py` |

## Commands (run from `vulnerability_service/`)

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
| `make profile` | profile the Sprint I and Sprint II code and compare them |
| `make init-db` | create the Sprint II demo database |
| `make run` | local server on 5007 using `database/service7_sprint2.db` |
| `make demo` | the servers the Postman folder **Service 7 – Sprint II** needs |
| `make docker-build` | image `service7-vulnerabilities:2.0.0` |
| `make compose-up`, `compose-ps`, `compose-down` | start, inspect and stop the containers |
| `make clean` | remove build output and caches |

Container logs: `docker logs service7-vulnerabilities`.

`build.py` holds the project metadata, the dependencies and the build tasks. Because
Service 7 imports the shared `common/` and `database/` packages, its `stage_sources` task
copies them next to the service so the wheel is complete.

Tests, profiling, the demo and local runs never use `database/security_incident.db`.

## Enhancement: Security Response Recommendation

**Problem.** A CVSS score says how bad a vulnerability is in general, not how urgent it is
here. The same CVE matters more on a critical server, when threat intelligence mentions
it, or when the asset already has an open incident.

**Design.** Fixed rules turn that context into a score from 0 to 100, a priority with a
target date and a list of next actions. The answer always shows the points behind the
score, so an analyst can check it. Nothing is stored: each request reads the current
records, so a new threat or a status change is reflected immediately.

| Factor | Data used | Points |
|---|---|---|
| CVSS score | `vulnerabilities.cvss_score` | score × 5 (0 to 50) |
| Asset criticality | `assets.criticality_level` (Service 2) | Low 5, Medium 12, High 18, Critical 25 |
| Threat intelligence | a record in `threats` (Service 4) whose value or description names the CVE | 15 |
| Open incident | an incident on the same asset (Service 3) that is not Resolved or Closed | 10 |

| Priority | Score | Target date |
|---|---|---|
| P1 | 70 or more | 3 days after the creation date |
| P2 | 50 to 69.9 | 14 days |
| P3 | 30 to 49.9 | 30 days |
| P4 | below 30 | 90 days |

The points, limits and days are our own policy, not an external standard. They are
constants at the top of `recommendation.py`.

**Actions** depend on the same data: escalate when the target date has passed, restrict
network access for P1, search the logs for the related threat indicators, keep the
evidence of open incidents, and always the next step of the status workflow.

### Endpoints

Both are for Security Administrator, Security Analyst and Auditor.

| API | Method and path |
|---|---|
| Ranked list of unresolved vulnerabilities | `GET /vulnerabilities/recommendations/AdamYahya` |
| Recommendation for one vulnerability | `GET /vulnerabilities/{vulnerability_id}/recommendation/AdamYahya` |

The list order is highest score, then earliest target date, then id.

Example (`200`, demo data):

```json
{
  "status": "success",
  "message": "Recommendation generated successfully",
  "data": {
    "vulnerability_id": 2,
    "title": "Web server path traversal",
    "cve_id": "CVE-2024-11111",
    "status": "Open",
    "asset_id": 1,
    "asset_name": "Payment Server",
    "priority": "P1",
    "score": 87.5,
    "due_date": "2026-12-06",
    "overdue": false,
    "factors": [
      {"factor": "CVSS score", "value": 7.5, "points": 37.5},
      {"factor": "Asset criticality", "value": "Critical", "points": 25},
      {"factor": "CVE named in threat intelligence (threat ids)", "value": [1], "points": 15},
      {"factor": "Open incidents on the asset (incident ids)", "value": [1], "points": 10}
    ],
    "actions": [
      "Restrict network access to Payment Server until it is fixed",
      "Search the logs for the indicators in threat record(s) 1",
      "Check for signs of exploitation and keep the evidence of open incident(s) 1",
      "Confirm that Payment Server is affected and move the status to Under Investigation"
    ]
  }
}
```

In the demo this CVSS 7.5 vulnerability (87.5 points, P1) is ranked above a CVSS 9.8 one
on a test laptop (54 points, P2).

A Resolved or Closed vulnerability has `priority`, `score` and `due_date` set to `null`
and is not in the list. Errors: 400 for a bad id, 401, 403, and 404
when the vulnerability does not exist.

**Limits.** A threat is linked only when its text contains the CVE identifier, because the
`threats` table has no CVE column. The list is calculated on every request, so its cost
grows with the number of unresolved vulnerabilities.

## HTTP status codes (requirement 5)

Every error has the body `{"status": "error", "message": "..."}`. 500 and 503 also have an
`error_id` that matches a line in the service log.

| Code | Meaning in Service 7 | Example |
|---|---|---|
| 400 | Invalid input: missing or unknown field, malformed JSON, bad id, rule broken | `severity_level Low does not match cvss_score 9.8 (this score means Critical)` |
| 401 | No, invalid or expired token. | `Token has expired, please log in again` |
| 403 | Valid token, but the role is not allowed or the account is suspended | `User does not have permission to perform this operation` |
| 404 | The vulnerability or route does not exist | `Vulnerability not found` |
| 405 | The route exists, the method does not | `Method not allowed for this endpoint` |
| 409 | Conflicts with stored data | `This CVE is already recorded for this asset` |
| 500 | Unexpected error in the code | `Internal server error. The problem was logged; quote the error_id if you report it.` |
| 503 | The database cannot be opened or is locked. | `The vulnerability database is temporarily unavailable. Please try again shortly.` |

**Unexpected errors.** The client gets the generic message and the `error_id`, never the
exception text, stack trace, SQL or file paths. The full traceback goes to the service
log under the same `error_id`. A database error is a 503 only when it means the database
is unavailable. Other database errors are bugs and stay 500.

`make demo` starts one instance with `SERVICE7_FAULT_INJECTION=1` for the 500 (the
diagnostics route answers 404 without it) and one with a missing database for the 503.

**Sprint I bugs fixed**

* `cvss_score: NaN` passed the range check and ended as a misleading 409. It is now 400.
* An id too large for SQLite caused a 500. It is now 400.
* Text with a lone surrogate (`"\ud800"`) and extremely deeply nested JSON caused a 500.
  Both are now 400.

## Docker

* Two-stage build on `python:3.12-alpine`, gunicorn with 2 workers, non-root user.
* No secret is in the image. The container reads them from `.env.service7` (git-ignored,
  copy `.env.service7.example`) and refuses to start without `SECRET_KEY` and
  `ADMIN_PASSWORD`.
* A vulnerability needs an asset, and callers log in at Service 1. `compose.yaml`
  therefore runs Services 1, 2 and 7 on one network (`service7-net`) with one volume
  (`service7-data`) for the shared SQLite database.

| Container | Host port | Container port |
|---|---|---|
| `service7-vulnerabilities` | 8007 | 5007 |
| `service7-users` | 8071 | 5001 |
| `service7-assets` | 8072 | 5002 |

* The containers start one after the other (`depends_on: service_healthy`), because each
  one prepares the shared database.
* The health check expects a 404 from an unknown route. It does not call a protected
  route, because each refused request would add an entry to the audit log.
* Data survives `make compose-down` and `make compose-up`. Only
  `docker compose ... down -v` deletes the volume.

## Tests

| File | Covers |
|---|---|
| `test_models.py` | validation rules, CVSS and severity boundaries, status order (`pytest.raises`) |
| `test_vulnerabilities_api.py` | create, read, search, update, delete, role matrix |
| `test_recommendation.py` | scoring rules and boundaries, target dates, actions, ranking |
| `test_errors.py` | 400, 401, 403, 404, 405, 500 and 503 |

Result: 112 passed, 0 failed, 0 skipped, 100 % statement and branch coverage. Each test
uses its own temporary database.
