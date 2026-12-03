# Makefile for Service 2 - Assets (Sprint II)
# Implemented by: Adam Yahya
#
# Run every target from this directory (asset_service/). `make help` lists them.

PROJECT_ROOT := $(abspath ..)
VENV         ?= $(PROJECT_ROOT)/.venv
PYTHON       := $(VENV)/bin/python
PYB          := $(VENV)/bin/pyb

# Local runs use their own database so Sprint I demonstration data is never changed.
DB_PATH      ?= $(PROJECT_ROOT)/database/service2_sprint2.db
PORT         ?= 5002
LABEL        ?= before
IMAGE        ?= service2-assets
TAG          ?= 2.0.0
COMPOSE      := docker compose -f compose.yaml --env-file .env.service2

export PYTHONPATH := $(PROJECT_ROOT)

.DEFAULT_GOAL := help
.PHONY: help venv install install-dev lint build test coverage profile init-db indexes run \
        package demo network docker-build compose-up compose-ps \
        compose-down clean

help:  ## List the targets
	@grep -E "^[a-z-]+:.*## " $(MAKEFILE_LIST) | awk -F ":.*## " '{printf "  %-14s %s\n", $$1, $$2}'

venv:  ## Create the project virtual environment (../.venv) if it is missing
	@test -x "$(PYTHON)" || python3 -m venv "$(VENV)"

install: venv  ## Install the runtime dependencies
	"$(PYTHON)" -m pip install -r requirements.txt

install-dev: venv  ## Install runtime, build, test and profiling tools
	"$(PYTHON)" -m pip install -r requirements-dev.txt

lint:  ## Run the flake8 quality gate through PyBuilder
	"$(PYB)" analyze

build:  ## Full PyBuilder build: clean, flake8, pytest + coverage, sdist and wheel
	"$(PYB)"

test:  ## Run the pytest suite against temporary databases
	"$(PYTHON)" -m pytest -v

coverage:  ## Measure test coverage (terminal report + HTML in target/coverage-html)
	"$(PYTHON)" -m coverage run --rcfile=.coveragerc -m pytest -q -p no:cacheprovider
	"$(PYTHON)" -m coverage report --rcfile=.coveragerc
	"$(PYTHON)" -m coverage html --rcfile=.coveragerc

profile:  ## Profile CPU, lines, memory and query plans (LABEL=before|after)
	"$(PYTHON)" -m asset_service.profiling.run_all --label $(LABEL)

init-db:  ## Create the Sprint II demo database (schema + default admin)
	DB_PATH="$(DB_PATH)" "$(PYTHON)" -m database.init_db

indexes: init-db  ## Create the Service 2 database indexes in the demo database
	DB_PATH="$(DB_PATH)" "$(PYTHON)" -m asset_service.indexing

run: indexes  ## Run Service 2 locally (PORT, default 5002) with the Sprint II demo database
	DB_PATH="$(DB_PATH)" SERVICE2_PORT=$(PORT) "$(PYTHON)" -m asset_service.app

demo:  ## Start the Postman demo servers (Service 1 on 5041, Service 2 on 5042-5044)
	"$(PYTHON)" -m asset_service.demo.servers

package:  ## Build the sdist and wheel with PyBuilder (tests skipped)
	"$(PYB)" clean publish -x run_unit_tests -x analyze
	@ls -l target/dist/*/dist/

docker-build:  ## Build the Docker image (build context = project root)
	docker build -f Dockerfile -t $(IMAGE):$(TAG) "$(PROJECT_ROOT)"

network:  ## Create the shared Docker network if it does not exist yet
	@docker network inspect security-incident-net >/dev/null 2>&1 \
	  || docker network create security-incident-net

compose-up: network  ## Start Service 2 with Docker Compose (network + volumes)
	$(COMPOSE) up -d --build --remove-orphans

compose-ps:  ## Show the Compose containers, ports and health
	$(COMPOSE) ps

compose-down:  ## Stop the Compose stack (data volumes are kept)
	$(COMPOSE) down

clean:  ## Remove build output, caches and coverage data
	rm -rf target .pytest_cache .coverage tests/__pycache__ __pycache__ profiling/__pycache__
