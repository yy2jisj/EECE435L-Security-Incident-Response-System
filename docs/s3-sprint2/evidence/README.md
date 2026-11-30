# Service 3 execution evidence

The Word report places the applicable figures beside the explanation. The PNGs are screenshots of browser-rendered views of saved command output, except for the Sprint I history image, which captures the public GitHub page directly. The Postman views use the request, input and response data recorded by the official Postman CLI.

| Requirement | Evidence |
| --- | --- |
| 1 — Build | `build/make-all-targets.txt` and `build/final-build.txt` record GNU Make, PyBuilder, the successful ZIP contents check, and the routes loaded from the unpacked bundle. |
| 2 — Testing | `tests/` contains the archived Sprint I run, final regression output, JUnit data, and coverage summaries and JSON. |
| 3 — Docker | `docker/build.txt` and `docker/run.txt` record the image, port mappings, Docker health, start and stop, mount, logs, and persistence. |
| 4 — Profiling | `profiling/before/` and `profiling/after/` contain the same Linux workload’s timed samples, cProfile binary and text output, line_profiler output, and memory_profiler output. `profiling/diagnostic-windows.txt` records the initial diagnostic. |
| 5 — HTTP errors | `postman/` contains all four local Postman CLI runs, including request and response data. The controlled 500 ran through a disposable HTTP process. |
| 6 — Health checks | Postman stages 01–03 show liveness, readiness, a real S1 stoppage and recovery. `docker/run.txt` confirms the corresponding container status transitions. |
| Git history | `git/local-history.txt` records the local implementation commits through Postman verification. `screenshots/github-sprint1.png` captures GitHub history at the Sprint I baseline. The feature branch’s GitHub history awaits authorized publication. |
