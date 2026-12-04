"""Start the demo servers used by the Service 2 Postman collection.

Implemented by: Adam Yahya

Usage (from asset_service/)::   make demo     (or: python -m asset_service.demo.servers)

Four local processes share one demo database (``target/demo/demo.db``, created
here, never the Sprint I database):

=====  ==========================  ==========================================
port   what                        used for
=====  ==========================  ==========================================
5041   Service 1 (users)           logging in to get tokens
5042   Service 2 (assets)          normal requests
5043   Service 2 with fault on     HTTP 500 (SERVICE2_FAULT_INJECTION=1)
5044   Service 2, database missing HTTP 503 (DB_PATH points to a missing folder)
=====  ==========================  ==========================================

Demo-only admin password: ``Demo-Admin-2026``. Press Ctrl-C to stop everything.
"""
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = SERVICE_DIR.parent
DEMO_DIR = SERVICE_DIR / "target" / "demo"
DEMO_DB = DEMO_DIR / "demo.db"
ADMIN_PASSWORD = "Demo-Admin-2026"

# (label, module, port, extra environment)
SERVERS = (
    ("Service 1 (users)", "user_service.app", 5041,
     {"SERVICE1_PORT": "5041", "SERVICE1_RATE_LIMIT_ENABLED": "0"}),
    ("Service 2 (assets)", "asset_service.app", 5042, {"SERVICE2_PORT": "5042"}),
    ("Service 2, fault injection", "asset_service.app", 5043,
     {"SERVICE2_PORT": "5043", "SERVICE2_FAULT_INJECTION": "1"}),
    ("Service 2, database missing", "asset_service.app", 5044,
     {"SERVICE2_PORT": "5044", "DB_PATH": str(DEMO_DIR / "missing-folder" / "assets.db")}),
)


def base_environment():
    environment = dict(os.environ)
    environment.update({"PYTHONPATH": str(PROJECT_ROOT), "DB_PATH": str(DEMO_DB),
                        "ADMIN_PASSWORD": ADMIN_PASSWORD})
    return environment


def prepare_database():
    """Create a fresh demo database with the admin user and the Service 2 indexes."""
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(DEMO_DB) + suffix).unlink(missing_ok=True)
    environment = base_environment()
    for module in ("database.init_db", "asset_service.indexing"):
        subprocess.run([sys.executable, "-m", module], env=environment, check=True,
                       stdout=subprocess.DEVNULL)


def wait_until_up(port, timeout=15):
    """True once the server answers HTTP (any status code counts)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
        except urllib.error.HTTPError:
            return True
        except OSError:
            time.sleep(0.3)
        else:
            return True
    return False


def main():
    prepare_database()
    processes = []
    try:
        for label, module, port, extra in SERVERS:
            environment = {**base_environment(), **extra}
            processes.append(subprocess.Popen(
                [sys.executable, "-m", module], env=environment, cwd=PROJECT_ROOT,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            state = "up" if wait_until_up(port) else "DID NOT START"
            print(f"  {port}  {label:<30} {state}")
        print(f"\nDemo database: {DEMO_DB}\nAdmin login: admin / {ADMIN_PASSWORD}"
              "\nImport postman/Security Incident System.postman_collection.json and run the"
              "\nfolder 'Service 2 – Sprint II' in order."
              "\nPress Ctrl-C to stop.")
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
