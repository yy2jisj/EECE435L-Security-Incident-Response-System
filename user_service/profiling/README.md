# Service 1 – Performance, memory and coverage profiling (Sprint II, requirement 4)

Implemented by: Adam Yahya

All numbers below come from `results/before/`, `results/after/` and
`results/comparison.txt`, produced by the scripts in this folder on the machine
described in `results/*/environment.txt` (Apple arm64, 10 cores, 24 GiB,
Python 3.14.2, Flask 3.1.3, SQLite 3.50.4).

## How to reproduce

```bash
cd user_service
make profile LABEL=after                     # or: python -m user_service.profiling.run_all --label after
python -m user_service.profiling.compare     # writes results/comparison.txt
make coverage                                # coverage.py report + HTML
```

## Workload (`workload.py`)

The profilers run the **real Service 1 views** through Flask's test client. Each
run rebuilds a dedicated database (`user_service/target/profiling/profile.db`,
never the demonstration database) with the default admin and **20 000 synthetic
users**, then executes a fixed request mix with a fixed random seed (435):

| Scenario | Requests | What it does |
|---|---|---|
| `lookup` | 300 | admin reads users by username, half of them in upper case (`GET /users/<name>/AdamYahya`) |
| `login` | 20 | successful password logins (`POST /users/login/AdamYahya`) |
| `conflict` | 30 | registrations rejected with 409 because the username exists |
| `list` | 5 | admin lists all 20 001 users (`GET /users/AdamYahya`) |

Timing is the median of 3 runs on fresh databases. Memory is measured first, in
a fresh process, so earlier runs cannot leave freed memory for it to reuse.

## Tools

| Tool | Output | Used for |
|---|---|---|
| `cProfile` + `pstats` | `cprofile.txt`, `cprofile.prof` | functions with the most total and own time |
| `line_profiler` 5.1 | `line_profile.txt` | expensive lines in `register`, `login`, `get_user`, `get_all_users`, the repository and `User.__init__` |
| `memory_profiler` 0.61 + `tracemalloc` | `memory.txt` | RSS peak and line-by-line memory of `GET /users`; exact Python allocation peak |
| SQLite `EXPLAIN QUERY PLAN` | `query_plans.txt` | whether username lookups use an index |
| `coverage.py` 7.17 | `make coverage`, PyBuilder `target/reports/` | statements and branches exercised by the pytest suite |

## What the "before" profile showed

* **cProfile:** `_hashlib.scrypt` (Werkzeug's password hash) was called **50**
  times and took **1.97 s of 3.14 s**. Only 20 of those calls were logins: the
  other **30 came from registrations that were rejected with 409**.
* **line_profiler:** in `register`, the `user = User(...)` line took **97.0 %**
  of the view's time, and inside `User.__init__` the
  `generate_password_hash(...)` line took **100 %** (39.6 ms per call), even
  though the duplicate-username check comes later and rejects the request.
* **line_profiler:** in `get_user`, `repository.get_by_username` took
  **75.2 %** of the view (1.6 ms per request).
* **EXPLAIN QUERY PLAN:** `username = ? COLLATE NOCASE` gave `SCAN users`. The
  UNIQUE index on `username` uses the default BINARY collation, so SQLite could
  not use it for a case-insensitive comparison and read all 20 001 rows. The
  login query (`... COLLATE NOCASE OR email = ?`) scanned too (1.396 ms).
* **cProfile / line_profiler for `GET /users`:** about 62 ms per request,
  split between `fetch_all` (`fetchall()` then `dict(row)` for each
  `sqlite3.Row`) and the JSON encoder, which sorts the keys of every object.
* **memory_profiler:** `GET /users` is the memory-intensive operation: about
  27 MiB of RSS and 22.4 MiB of Python allocations (tracemalloc) for one
  response of 20 001 users.

## The three optimizations

### 1. Hash the password only when the account is really created

*Change:* `models.User` validates the password immediately but computes
`password_hash` lazily on first access (inside `repository.insert_user`). The
duplicate-username, duplicate-email and role-permission checks in `register`
now run before any hashing.
*Why it is safe:* successful registrations still hash once with the same
algorithm. The plain password is dropped right after hashing. Test:
`tests/test_optimizations.py::test_rejected_registration_never_hashes`.

### 2. Case-insensitive index on `users.username`

*Change:* `CREATE INDEX users_username_nocase ON users (username COLLATE NOCASE)`
in `database/schema.sql` (it is applied to existing databases by
`python -m database.init_db` and by the container's entrypoint).
*Effect on the plans:* `get_by_username` became
`SEARCH users USING COVERING INDEX users_username_nocase`, and the login query
became a `MULTI-INDEX OR` of the new index and the email index (1.377 ms →
0.003 ms). Test: `test_username_lookups_use_the_nocase_index`.

### 3. Cheaper `GET /users` response

*Change:* `repository.get_all` reads plain tuples from the cursor and builds the
dictionaries in one pass, so no intermediate list of `sqlite3.Row` objects is
kept. `app.json.sort_keys = False` stops Flask from sorting the keys of every
object (keys now follow the column order). Tests:
`test_get_all_returns_plain_dicts_in_column_order`,
`test_list_response_keeps_natural_key_order`.

## Before and after (same workload, same machine)

| Scenario | Before (ms/request) | After (ms/request) | Change |
|---|---:|---:|---:|
| `lookup` | 2.142 | 0.884 | **−58.7 %** |
| `login` | 43.544 | 42.791 | −1.7 % (noise, see below) |
| `conflict` | 40.094 | 0.533 | **−98.7 %** |
| `list` | 61.958 | 51.561 | **−16.8 %** |

| Whole workload | Before | After | Change |
|---|---:|---:|---:|
| Wall time (median of 3) | 3.026 s | 1.395 s | −53.9 % |
| cProfile total time | 3.137 s | 1.478 s | −52.9 % |
| `scrypt` calls / time | 50 / 1.972 s | 20 / 0.790 s | −30 calls |
| `sqlite3.Connection.execute` own time | 0.397 s | 0.181 s | −54 % |
| JSON `iterencode` own time | 0.097 s | 0.068 s | −30 % |
| `register` view (line_profiler) | 1.225 s | 0.014 s | −98.9 % |
| `get_user` view (line_profiler) | 0.643 s | 0.283 s | −56 % |
| `get_all_users` view (line_profiler) | 0.241 s | 0.185 s | −23 % |
| `GET /users` RSS increase | 27.3 MiB | 23.6 MiB | −13.5 % |
| `GET /users` tracemalloc peak | 22.37 MiB | 22.14 MiB | −1.0 % |

## Interpretation

* Optimizations 1 and 2 give large, consistent CPU gains. They are visible in
  every tool: fewer `scrypt` calls in cProfile, the `User(...)` line no longer
  dominating `register`, and the query plan changing from `SCAN` to `SEARCH`.
* **Login did not get faster and was not expected to.** About 40 ms of each
  login is the scrypt password check, which is slow on purpose to resist
  password guessing. The −1.7 % is within run-to-run variation.
* Optimization 3 is mainly a **CPU** gain (−16.8 % per `GET /users`). Its
  memory effect is small: Python-level peak allocation changed by only −1.0 %,
  because the response still holds every user as a dictionary and as JSON text.
  The −13.5 % RSS change is partly allocator behaviour, so **no significant
  memory improvement is claimed**. The line-by-line report shows where the
  memory goes: building the list of 20 001 dictionaries adds about 9 MiB, and
  the rest is the JSON body. Pagination (`?limit=&offset=`) would bound memory
  per request, but it changes the API contract, so it is left as future work.

## Coverage

`make coverage` (or the PyBuilder build) runs the 221 tests under coverage.py
with branch coverage (figures from the `make coverage` terminal report, and the HTML report in `screenshots/service1_sprint2/04-profiling/fig-24-coverage-html.png`):

| Module | Statements | Branches | Coverage |
|---|---:|---:|---:|
| `app.py` | 310 | 104 | 94.2 % |
| `errors.py` | 39 | 6 | 100 % |
| `health.py` | 90 | 26 | 97.4 % |
| `mfa.py` | 100 | 22 | 99.2 % |
| `mfa_repository.py` | 39 | 4 | 100 % |
| `models.py` | 18 | 2 | 100 % |
| `rate_limit.py` | 73 | 16 | 100 % |
| `repository.py` | 32 | 0 | 100 % |
| `totp_code.py` | 25 | 0 | 100 % |
| **Total** | **726** | **180** | **96.9 %** |

The terminal report and `target/coverage-html/index.html` list the lines that
are not exercised. They are mainly defensive branches, such as a username
deleted between two queries, or an `IntegrityError` that the earlier
duplicate checks already prevent.

## Limitations and assumptions

* Single machine, single process, Flask test client: no network, no gunicorn
  workers, no concurrent clients. Absolute numbers will differ in Docker or on
  other hardware; the before/after comparison is what matters.
* The synthetic users share one password hash so the database builds in
  seconds. This does not change any query or code path that was measured.
* Audit-log writes are part of every request and are included in the timings.
* Profilers add overhead (line_profiler and memory_profiler in particular), so
  their absolute times are higher than the plain timing run; only compare like
  with like.
