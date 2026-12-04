"""Service 9 build tasks for the existing shared-source layout."""

from pathlib import Path
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import depends, init, task, use_plugin

use_plugin("core")

name = "eece435l-playbook-service"
version = "2.0.0"
summary = "Service 9 security playbooks API"
description = "Playbooks, response actions and incident-based recommendations."
default_task = "s9_build"

SERVICE = Path(__file__).resolve().parent
ROOT = SERVICE.parent
RUNTIME_PACKAGES = ("common", "database", "playbook_service", "user_service")


@init
def declare_dependencies(project):
    project.depends_on_requirements(str(ROOT / "requirements.txt"), declaration_only=True)
    project.depends_on_requirements(str(SERVICE / "requirements-container.txt"), declaration_only=True)
    project.build_depends_on_requirements(str(SERVICE / "requirements-dev.txt"))


@task(description="Run the Service 9 Pytest suite with isolated fixtures.")
@depends("prepare")
def s9_test():
    tests = sorted(str(path) for path in (ROOT / "tests").glob("test_playbook*.py"))
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "-o", "pythonpath=tests", *tests],
        check=True,
        cwd=ROOT,
    )


@task(description="Build and verify a Service 9 runtime source bundle.")
@depends("prepare")
def s9_package(project, logger):
    artifact = Path(project.expand_path("$dir_target", f"{name}-{version}.zip"))
    sources = [ROOT / "requirements.txt", ROOT / "database" / "schema.sql",
               SERVICE / "requirements-container.txt"]
    for package in RUNTIME_PACKAGES:
        sources.extend(path for path in (ROOT / package).glob("*.py")
                       if path.name not in {"build.py", "profile_s9.py"})
    with ZipFile(artifact, "w", compression=ZIP_DEFLATED) as bundle:
        for path in sorted(sources):
            bundle.write(path, path.relative_to(ROOT))
    with ZipFile(artifact) as bundle:
        invalid = bundle.testzip()
        if invalid is not None:
            raise ValueError(f"Invalid file in runtime bundle: {invalid}")
        logger.info("Verified %s with %d files", artifact.name, len(bundle.namelist()))


@task(description="Run tests and package Service 9.")
@depends(s9_test, s9_package)
def s9_build():
    pass
