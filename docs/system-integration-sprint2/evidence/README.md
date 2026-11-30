# Compose integration evidence

The Word report places each captioned figure beside the corresponding explanation. The screenshots are browser captures of selected lines from the saved command and HTTP transcript. Response excerpts identify their source fields. The full redacted transcript remains available below.

| Requirement | Evidence |
| --- | --- |
| Topology, builds and startup | `compose-workflow.txt` records configuration validation, the build of four runtime images, two complete stack startups and all nine mapped ports. `tool-versions.txt` records the engine and Compose versions. `missing-env-validation.txt` records the expected refusal to start without secrets. |
| Networking and persistent SQLite | The transcript records Docker network membership, DNS answers, mounts under UID/GID 10001, SQLite version and WAL, and post-recreation integrity checks. |
| System workflow | The transcript includes the real S1–S9 request inputs and recorded responses. Passwords and JWT values are redacted. |
| Enhancements and resilience | The transcript covers S3 readiness and liveness, S8 throttling and recovery, S9 ranking and authorization, dependency failures, reinitialization, restart, recreation, and down/up persistence. |
| Image dependency correction | `initial-s6-image-diagnosis.txt` records the initial missing incident model import from the compatibility image. The final transcript records the corrected runtime. |
| Full regression | `baseline-regression.txt`, `final-linux.txt`, `final-windows.txt` and their JUnit files record independent full-suite runs. |
| Incremental Git history | `local-git-history.txt` records the integration commits preceding the report commit. Remote GitHub screenshots await publication approval. |
