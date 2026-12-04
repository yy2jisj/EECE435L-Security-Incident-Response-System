# S9 execution evidence

The Word report places captioned figures alongside the requirements. The screenshots capture views of saved command output and actual Postman responses. Screenshots that show selected fields label the excerpt. The full outputs are retained below.

| Requirement | Evidence |
| --- | --- |
| Automated build | `build/` contains GNU Make and PyBuilder execution, ZIP inspection and route registration after extraction. |
| Testing and coverage | `tests/` contains baseline and release Pytest logs, coverage JSON, coverage summaries and JUnit XML. |
| Containerization and integration | `docker/` contains image builds, networking, runtime, restart, read-only fingerprints, SQLite outage and test-only server logs. |
| Profiling | `profiling/` contains matched before and after timings and the separate recommendation run, plus each CPU, line and memory report and raw pstats file. |
| HTTP and recommendations | `postman/` contains official Postman CLI logs for the lifecycle, ranked recommendations and dependency failures. |
| Git history | `git/` records the local commits before the evidence commit. GitHub screenshots await approval to publish. |
