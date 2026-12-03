# Service 1 – Sprint II: engineering work, MFA, rate limiting and health checks

Implemented by Adam Yahya. The Sprint I API (`docs/service1_api.md`) keeps
working unchanged. This file describes what Sprint II adds.

| Requirement | Where |
|---|---|
| 1. PyBuilder and Makefile | `user_service/build.py`, `user_service/Makefile` |
| 2. Pytest | `user_service/tests/`, `user_service/pytest.ini` |
| 3. Docker | `user_service/Dockerfile`, `Dockerfile.dockerignore`, `compose.yaml`, `docker/entrypoint.sh`, `.env.service1.example` |
| 4. Profiling | `user_service/profiling/` (analysis in `profiling/README.md`) |
| 5. HTTP status codes | `user_service/errors.py` (table below) |
| 6. Enhancement 1: MFA | `user_service/mfa.py`, `user_service/mfa_repository.py`, MFA routes in `user_service/app.py`, tables in `database/schema.sql` |
| 6. Enhancement 2: Rate limiting and throttling | `user_service/rate_limit.py`, `rate_limit_hits` table, `tests/test_rate_limit.py` |
| 6. Enhancement 3: Health and readiness checks | `user_service/health.py`, probe routes in `user_service/app.py`, Docker `HEALTHCHECK`, `tests/test_health.py` |

## Commands (run from `user_service/`)

```bash
make help                 # list every target
make install-dev          # runtime + build/test/profiling tools into ../.venv
make test                 # pytest (temporary databases only)
make coverage             # coverage.py report + target/coverage-html/
make build                # PyBuilder: clean, flake8, pytest+coverage, sdist and wheel
make run                  # local server on 5001 using database/service1_sprint2.db
make demo                 # Postman demo servers on 5031, 5032 (rate limit) and 5011 (no database)
make profile LABEL=after  # CPU, line, memory profiling and query plans
make docker-build         # image service1-users:2.0.0
make compose-up           # container on host port 8001, volume + network
make compose-down
```

Local runs and tests never use `database/security_incident.db`, so the Sprint I
demonstration data is not changed.

## Multi-factor authentication (TOTP)

**Factor:** 6-digit time-based one-time passwords (RFC 6238, SHA-1, 30 s), as
shown by Google Authenticator, Microsoft Authenticator, 1Password and others.
Implemented with the Python standard library only and checked against the RFC
4226 and RFC 6238 test vectors (`tests/test_totp.py`).

**Security properties**

* The TOTP seed is never stored. The database keeps a random salt per
  enrollment. The seed is `HMAC-SHA256(MFA_SEED_KEY, user_id, salt)`, and
  `MFA_SEED_KEY` lives in the environment, so a copied database file alone
  cannot generate codes.
* Starting enrollment needs the current password, so a stolen token alone
  cannot attach an attacker's authenticator.
* MFA turns on only after a valid code proves the app is set up.
* Codes are accepted for the current step ±1 (clock drift) and never twice
  (replay protection).
* The second step uses a random one-time `mfa_token` (only its SHA-256 is
  stored). It expires after 5 minutes, allows 5 wrong codes, and is not a JWT,
  so no service accepts it as an access token.
* 10 wrong codes in a row lock MFA for 15 minutes (`429` with `Retry-After`).
* 10 one-time recovery codes are shown once, at activation, and stored as
  keyed hashes.
* Every MFA event is written to the audit log (Service 5).

**Enforcement**

* An account with MFA enabled cannot log in with the password alone.
* Tokens carry `mfa` and `amr` claims (`["pwd"]` or `["pwd", "otp"]`,
  RFC 8176).
* **Step-up:** creating a *Security Administrator* account and resetting a
  user's MFA require a token from an MFA-verified login. Without one the answer
  is `403`.
* Other operations accept password-only tokens, so the other services'
  Sprint I flows (which log in as the seeded admin) keep working.

### Endpoints

| API | Method and path | Access | Success |
|---|---|---|---|
| Start enrollment | `POST /users/mfa/setup/AdamYahya` body `{"password"}` | any logged-in user | 201 |
| Activate MFA | `POST /users/mfa/activate/AdamYahya` body `{"code"}` | the enrolling user | 200 |
| Login (step 1) | `POST /users/login/AdamYahya` | public | 200 with `mfa_required: true` |
| Login (step 2) | `POST /users/login/mfa/AdamYahya` body `{"mfa_token", "code"}` or `{"mfa_token", "recovery_code"}` | public | 200 with the JWT |
| MFA status | `GET /users/mfa/status/AdamYahya` | any logged-in user | 200 |
| Reset a user's MFA | `DELETE /users/{user_id}/mfa/AdamYahya` | Security Administrator, MFA session | 200 |

Enrollment response (`201`, abbreviated):

```json
{
  "status": "success",
  "message": "MFA enrollment started. Add the secret to an authenticator app, then confirm it with a code",
  "data": {
    "secret": "JHPJ7745OQZ6T6MCPWEIHODNQJI2ZH3O",
    "otpauth_uri": "otpauth://totp/Security%20Incident%20System:admin?secret=...&issuer=Security+Incident+System&algorithm=SHA1&digits=6&period=30",
    "digits": 6, "period": 30, "algorithm": "SHA1",
    "next": "POST /users/mfa/activate/AdamYahya"
  }
}
```

Login step 1 for an MFA account (`200`):

```json
{
  "status": "success",
  "message": "Password accepted. Complete the login with a code from your authenticator app",
  "data": {"mfa_required": true, "mfa_token": "<one-time token>", "expires_in": 300,
           "methods": ["code", "recovery_code"], "next": "POST /users/login/mfa/AdamYahya"}
}
```

For demos without a phone, `python -m user_service.totp_code <secret>` prints
the current code, exactly as an authenticator app would.

| Endpoint | Status | When |
|---|---|---|
| setup | 400 | password missing or not text |
| setup | 401 | no or invalid token, or wrong password |
| setup | 409 | MFA already enabled |
| activate | 400 | code not 6 digits, or wrong code |
| activate | 409 | no enrollment in progress, or already enabled |
| login/mfa | 400 | missing `mfa_token`, both or neither of `code`/`recovery_code`, bad format |
| login/mfa | 401 | wrong code (with attempts left), or challenge unknown/expired/used |
| login/mfa | 403 | account suspended or deactivated between the two steps |
| login/mfa | 429 | 5 wrong codes for this login, or account locked (`Retry-After`) |
| register | 403 | Security Administrator requested without an MFA-verified session |
| reset | 403 | not an administrator, or no MFA-verified session |
| reset | 404 | no such user, or the user has no MFA enrollment |

## Rate limiting and throttling (enhancement 2)

Brute-force and abuse protection for the endpoints an attacker would hammer,
and for the most expensive one (`GET /users`, about 60 ms and 27 MiB per call
with 20 000 users, see `profiling/README.md`).

| Bucket | Endpoints | Default (per client address) | Variable |
|---|---|---|---|
| `login` | `POST /users/login/AdamYahya` | 10 per 60 s | `SERVICE1_RATE_LIMIT_LOGIN` |
| `mfa-verify` | `POST /users/login/mfa/AdamYahya` | 10 per 60 s | `SERVICE1_RATE_LIMIT_MFA_VERIFY` |
| `register` | `POST /users/register/AdamYahya` | 20 per 60 s | `SERVICE1_RATE_LIMIT_REGISTER` |
| `mfa-setup` | `POST /users/mfa/setup/AdamYahya`, `POST /users/mfa/activate/AdamYahya` | 10 per 60 s | `SERVICE1_RATE_LIMIT_MFA_SETUP` |
| `list-users` | `GET /users/AdamYahya` | 30 per 60 s | `SERVICE1_RATE_LIMIT_LIST_USERS` |

* **Algorithm:** sliding-window log. Each accepted request is a row in
  `rate_limit_hits`; a request is accepted while the client has fewer than
  `limit` rows for that bucket in the last `window` seconds. The state is in
  SQLite, so both gunicorn workers and restarts share it.
* **Counted before validation:** malformed bodies and wrong passwords use a
  slot; while blocked, even the right password gets `429`.
* **Headers:** `X-RateLimit-Limit`, `X-RateLimit-Remaining`,
  `X-RateLimit-Reset` on every limited endpoint; `Retry-After` on `429`.
* **No amplification:** rejected requests are not stored, except one marker
  per window, which also limits the audit log to one *Rate limit exceeded*
  entry per blocked period. Each rejection is also logged to the service log.
* **Configurable:** a value that does not parse falls back to the default (a
  typo cannot disable protection). `SERVICE1_RATE_LIMIT_ENABLED=0` turns
  limiting off (the profiling workload does this).
* **Limitation:** the key is the TCP peer address. `X-Forwarded-For` is
  ignored on purpose because any client can forge it; behind a load balancer
  the proxy address would be shared until `ProxyFix` is configured.

Demo with a low limit: `SERVICE1_RATE_LIMIT_LOGIN=3/60 make run`, or set it in
`.env.service1` and `make compose-up`.

## Health and readiness checks (enhancement 3)

| Probe | Route | Healthy | Unhealthy |
|---|---|---|---|
| Liveness | `GET /users/health/live/AdamYahya` | 200 `alive` (uptime, version) | no answer at all |
| Readiness | `GET /users/health/ready/AdamYahya` | 200 `ready` / `degraded` | 503 `not_ready` + `Retry-After: 30` |

Readiness checks the **database** (opened with `mode=rw`, so a missing file is
reported, never silently created), the **schema** (all six Service 1 tables),
**writability** (file permissions plus a write lock within 1 s) and the
**configuration** (non-critical: development `SECRET_KEY` or missing
`MFA_SEED_KEY` gives `degraded`). Bodies name the failing check and a short
reason; never paths, SQL or exception text. Both probes are public, not rate
limited and sent with `Cache-Control: no-store`.

**How an operator uses them:** liveness failing means the process is stuck,
so restart it. Readiness failing means stop sending traffic, read
`checks.<name>.reason`, fix the dependency, and wait for 200; restarting would
not help. `degraded` means it works but is misconfigured for production. The
Docker `HEALTHCHECK` calls the readiness probe every 15 s, so `docker ps` shows
`(unhealthy)` after 3 failures, and Compose `depends_on: condition:
service_healthy` can wait for it.

Unhealthy demo in Docker: `docker exec service1-users chmod 000
/data/security_incident.db`, wait about 45 s for `docker ps` to show
`(unhealthy)`, then `chmod 644` it back.

## HTTP status codes (requirement 5)

Every error uses one body shape: `{"status": "error", "message": "..."}`. 500
and 503 also include an `error_id` that matches a line in the service log.

| Code | Meaning in Service 1 | Example |
|---|---|---|
| 400 | Invalid input: missing or unknown field, malformed JSON, bad id, rule broken | `Missing required fields: email` |
| 401 | Not authenticated: no, invalid or expired token, wrong password or MFA code. Sent with `WWW-Authenticate: Bearer realm="service1"` | `Token has expired, please log in again` |
| 403 | Authenticated but not allowed: role, own-record rule, suspended account, MFA step-up | `User does not have permission to perform this operation` |
| 404 | Resource or route does not exist | `User not found` |
| 405 | Route exists, method does not | `Method not allowed for this endpoint` |
| 409 | Conflicts with stored data | `Username already exists` |
| 413 | Body larger than 64 KiB | `The data value transmitted exceeds the capacity limit.` |
| 429 | Too many wrong MFA codes, or a rate limit reached (`Retry-After`) | `Too many requests. The limit for this endpoint is 10 per 60 seconds...` |
| 500 | Unexpected error in the code | `Internal server error. The problem was logged; quote the error_id if you report it.` |
| 503 | Database cannot be opened or is locked (`Retry-After: 30`) | `The user database is temporarily unavailable. Please try again shortly.` |

**Unexpected errors.** The client gets only the generic message and an
`error_id`, never the exception text, stack trace, SQL, file paths or
configuration. The full traceback is logged under the same `error_id`.
`sqlite3.OperationalError` is a 503 only when it means the database is
unavailable (cannot open, locked, read-only, disk full). Other database errors
are programming errors and stay 500.

**Demonstrating 500 and 503**

* 500: start the service with `SERVICE1_FAULT_INJECTION=1` and call
  `GET /users/diagnostics/fault/AdamYahya`. Without the variable this route
  answers 404.
* 503: start the service with `DB_PATH` pointing to a folder that does not
  exist, for example
  `DB_PATH=/tmp/missing/users.db SERVICE1_PORT=5011 python -m user_service.app`,
  and send any request.

## Configuration and secrets

| Variable | Used for | Default |
|---|---|---|
| `SECRET_KEY` | signing JWTs (shared by all services) | from `.env` |
| `MFA_SEED_KEY` | deriving TOTP seeds and hashing recovery codes | derived from `SECRET_KEY` with a warning (local development only) |
| `ADMIN_PASSWORD` | password of the seeded admin on first start | from `.env` |
| `DB_PATH` | SQLite file | `database/security_incident.db` |
| `SERVICE1_HOST`, `SERVICE1_PORT` | dev server bind address | `127.0.0.1`, `5001` |
| `SERVICE1_FAULT_INJECTION` | enables the 500 demonstration route | off |
| `SERVICE1_RATE_LIMIT_ENABLED` | `0` switches every rate limit off | on |
| `SERVICE1_RATE_LIMIT_<BUCKET>` | `<requests>/<seconds>` for `LOGIN`, `MFA_VERIFY`, `REGISTER`, `MFA_SETUP`, `LIST_USERS` | see the rate-limiting table |

The Docker image contains no secret. The container reads them from
`user_service/.env.service1` (git-ignored; copy `.env.service1.example`), and
the entrypoint refuses to start if `SECRET_KEY`, `MFA_SEED_KEY` or
`ADMIN_PASSWORD` is missing.
