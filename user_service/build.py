"""PyBuilder build descriptor for Service 1.

Implemented by: Adam Yahya

Run from ``user_service/``: ``pyb`` (clean, lint, tests with coverage, package),
or ``pyb -t`` to list the tasks. ``stage_sources`` copies ``common`` and
``schema.sql`` into ``target/stage``. No ``*.db`` files are packaged.
"""
import os
import shutil

from pybuilder.core import Author, after, init, task, use_plugin

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("python.flake8")
use_plugin("python.distutils")

SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SERVICE_DIR)

name = "service1-users"
version = "2.0.0"
summary = "Service 1: user management, JWT authentication and TOTP multi-factor authentication"
description = ("Users and Authentication microservice of the Security Incident Detection "
               "and Response Management System (EECE 435L, Sprint II).")
authors = [Author("Adam Yahya", "")]
license = "Course project - EECE 435L, American University of Beirut"
default_task = ["clean", "analyze", "run_unit_tests", "publish"]

SERVICE_FILES = ["__init__.py", "app.py", "errors.py", "health.py", "mfa.py",
                 "mfa_repository.py", "models.py", "rate_limit.py", "repository.py",
                 "totp_code.py"]
DATABASE_FILES = ["__init__.py", "init_db.py", "migrate_notifications.py",
                  "migrate_playbooks.py", "schema.sql"]


@init
def set_properties(project):
    project.set_property("dir_source_main_python", "$dir_target/stage")
    project.set_property("dir_source_unittest_python", "tests")
    project.depends_on_requirements("requirements.txt")
    project.build_depends_on("pytest", "==9.2.0")
    project.build_depends_on("coverage", "==7.17.3")

    project.set_property("flake8_max_line_length", 100)
    project.set_property("flake8_break_build", True)
    project.set_property("flake8_include_test_sources", False)
    # Service 8/9 migration scripts belong to a teammate and are not linted here.
    # common/config.py and database/init_db.py are Sprint 1 files, shared and not edited in Sprint II.
    project.set_property("flake8_exclude_patterns", "migrate_*.py,config.py,init_db.py")
    project.set_property("flake8_verbose_output", True)

    project.include_file("database", "schema.sql")
    project.set_property("distutils_readme_description", False)
    project.set_property("distutils_classifiers", [
        "Programming Language :: Python :: 3",
        "Framework :: Flask",
        "Topic :: Security",
    ])


@after("prepare")
def stage_sources(project, logger):
    """Copy Service 1 and the shared packages it imports into target/stage."""
    stage = project.expand_path("$dir_source_main_python")
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(stage)

    layout = {
        "user_service": (SERVICE_DIR, SERVICE_FILES),
        "database": (os.path.join(PROJECT_ROOT, "database"), DATABASE_FILES),
    }
    for package, (source, files) in layout.items():
        os.makedirs(os.path.join(stage, package))
        for file_name in files:
            shutil.copy2(os.path.join(source, file_name), os.path.join(stage, package))
    shutil.copytree(os.path.join(PROJECT_ROOT, "common"), os.path.join(stage, "common"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    logger.info("Staged user_service, common and database into %s", stage)


@task("run_unit_tests", description="Run the Service 1 pytest suite under coverage.py")
def run_pytest_with_coverage(project, logger, reactor):
    """Run pytest in PyBuilder's build venv and write the reports to target/reports."""
    python_env = reactor.python_env_registry["build"]
    reports = project.expand_path("$dir_reports")
    environment = {"PYTHONPATH": PROJECT_ROOT, "COVERAGE_FILE": os.path.join(reports, ".coverage")}
    steps = [
        ("pytest", ["-m", "coverage", "run", "--rcfile=.coveragerc", "-m", "pytest", "-q",
                    "-p", "no:cacheprovider",
                    "--junitxml=" + os.path.join(reports, "pytest-junit.xml")]),
        ("coverage", ["-m", "coverage", "report", "--rcfile=.coveragerc"]),
        ("coverage_xml", ["-m", "coverage", "xml", "--rcfile=.coveragerc",
                          "-o", os.path.join(reports, "coverage.xml")]),
    ]
    for label, arguments in steps:
        log_file = os.path.join(reports, label + ".txt")
        exit_code = python_env.execute_command(python_env.executable + arguments,
                                               outfile_name=log_file, env=environment,
                                               cwd=SERVICE_DIR)
        with open(log_file, encoding="utf-8") as output:
            lines = output.read().strip().splitlines()
        summary = [line for line in lines if line.startswith("TOTAL")] or lines[-1:]
        logger.info("%s: %s", label, summary[0] if summary else "written to " + log_file)
        if exit_code != 0:
            raise Exception(f"{label} failed with exit code {exit_code}; see {log_file}")
