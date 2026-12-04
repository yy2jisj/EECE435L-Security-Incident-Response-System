"""Start the demo servers used by the Service 1 Postman folder.

Implemented by: Adam Yahya

Usage (from user_service/)::   make demo

=====  ======================================  ===================
port   what                                    used for
=====  ======================================  ===================
5031   Service 1, fault injection on           normal requests, 500
5032   Service 1, login limit of 3 per 60 s    rate limiting
5011   Service 1, database missing             503
=====  ======================================  ===================

Each start creates new demo databases in ``target/demo/``, never the Sprint I database.
Server logs go to ``target/demo/<port>.log``.

Demo-only admin password: ``Demo-Admin-2026``. Press Ctrl-C to stop everything.
"""
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = SERVICE_DIR.parent
DEMO_DIR = SERVICE_DIR / "target" / "demo"
ENVIRONMENT = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT),
               "ADMIN_PASSWORD": "Demo-Admin-2026",
               "SECRET_KEY": secrets.token_hex(32), "MFA_SEED_KEY": secrets.token_hex(32)}

# (port, database inside DEMO_DIR, extra environment)
SERVERS = (
    (5031, "main.db", {"SERVICE1_FAULT_INJECTION": "1"}),
    (5032, "ratelimit.db", {"SERVICE1_RATE_LIMIT_LOGIN": "3/60"}),
    (5011, "missing-folder/users.db", {}),
)


def prepare_databases():
    """Create fresh demo databases with the default administrator."""
    shutil.rmtree(DEMO_DIR, ignore_errors=True)
    DEMO_DIR.mkdir(parents=True)
    for name in ("main.db", "ratelimit.db"):
        subprocess.run([sys.executable, "-m", "database.init_db"], cwd=PROJECT_ROOT, check=True,
                       env={**ENVIRONMENT, "DB_PATH": str(DEMO_DIR / name)},
                       stdout=subprocess.DEVNULL)


def main():
    prepare_databases()
    processes = []
    try:
        for port, database, extra in SERVERS:
            with open(DEMO_DIR / f"{port}.log", "w", encoding="utf-8") as log:
                processes.append(subprocess.Popen(
                    [sys.executable, "-m", "user_service.app"], cwd=PROJECT_ROOT,
                    stdout=log, stderr=log,
                    env={**ENVIRONMENT, **extra, "DB_PATH": str(DEMO_DIR / database),
                         "SERVICE1_PORT": str(port)}))
        time.sleep(2)
        if any(process.poll() is not None for process in processes):
            sys.exit("A server did not start. Is port 5031, 5032 or 5011 in use?")
        print("Service 1 demo servers up on 5031, 5032 and 5011. Press Ctrl-C to stop.",
              flush=True)
        while all(process.poll() is None for process in processes):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait(timeout=5)
        print("\nDemo servers stopped.")


if __name__ == "__main__":
    main()
