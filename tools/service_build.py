"""PyBuilder helpers for the S4, S5 and S6 service configurations."""
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile, ZIP_DEFLATED


def run_tests(service):
    root = service.parent
    group = service.name.split("_")[0]
    tests = sorted((root / "tests").glob(f"test_{group}*.py"))
    subprocess.run([sys.executable, "-m", "coverage", "run", f"--source={service.name}",
                    "--omit=*/build.py", "-m", "pytest", "-q", "-o", "pythonpath=tests",
                    *tests, root / "tests" / "sprint2" / group], cwd=root, check=True)
    subprocess.run([sys.executable, "-m", "coverage", "report", "-m"], cwd=root, check=True)


def package(service, artifact, model_packages):
    root = service.parent
    files = [root / "requirements.txt", root / "database/schema.sql",
             service / "requirements-container.txt"]
    for package_dir in [service, root / "common", root / "database"]:
        files.extend(p for p in package_dir.glob("*.py") if p.name != "build.py")
    for name in model_packages:
        files.extend(root / name / filename for filename in ("__init__.py", "models.py"))
    # Strip machine-specific paths and local data from the deployable bundle.
    with ZipFile(artifact, "w", ZIP_DEFLATED) as bundle:
        for file in sorted(files):
            bundle.write(file, file.relative_to(root))
    with ZipFile(artifact) as bundle:
        if bundle.testzip():
            raise ValueError(f"Invalid runtime archive: {artifact}")
        print(f"Verified {Path(artifact).name} ({len(bundle.namelist())} files)")
