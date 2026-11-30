"""Security reporting build, test and package tasks."""
import os
from pathlib import Path
import sys

from pybuilder.core import depends, init, task, use_plugin

SERVICE = Path(__file__).resolve().parent
sys.path.insert(0, str(SERVICE.parent))
from tools.service_build import package, run_tests

use_plugin("core")
name = "eece435l-report-service"
summary = "Security reporting API"
version = "2.0.0"
default_task = "build_service"


@init
def dependencies(project):
    project.depends_on_requirements(str(SERVICE.parent / "requirements.txt"), declaration_only=True)
    project.depends_on_requirements(str(SERVICE / "requirements-container.txt"), declaration_only=True)
    project.build_depends_on_requirements(str(SERVICE / "requirements-dev.txt"), declaration_only=True)


@task
@depends("prepare")
def test_service(project):
    os.environ["COVERAGE_FILE"] = project.expand_path("$dir_target", ".coverage")
    run_tests(SERVICE)


@task
@depends("prepare")
def package_service(project):
    package(SERVICE, project.expand_path("$dir_target", name + "-" + version + ".zip"), ('incident_service', 'asset_service', 'vulnerability_service', 'threat_service'))


@task
@depends(test_service, package_service)
def build_service():
    """Test the service and verify its runtime ZIP."""
