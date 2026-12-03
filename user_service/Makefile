# Makefile for Service 1 - Users and Authentication (Sprint II)
# Implemented by: Adam Yahya
#
# Run every target from this directory (user_service/). `make help` lists them.

PROJECT_ROOT := $(abspath ..)
VENV         ?= $(PROJECT_ROOT)/.venv
PYTHON       := $(VENV)/bin/python
PYB          := $(VENV)/bin/pyb

# Local runs use their own database so Sprint I demonstration data is never changed.
DB_PATH      ?= $(PROJECT_ROOT)/database/service1_sprint2.db
PORT         ?= 5001
LABEL        ?= before
IMAGE        ?= service1-users
TAG          ?= 2.0.0
COMPOSE      := docker compose -f compose.yaml --env-file .env.service1

export PYTHONPATH := $(PROJECT_ROOT)

.DEFAULT_GOAL := help
.PHONY: help venv install install-dev lint build test coverage profile init-db run \
        package demo docker-build docker-run docker-logs docker-stop compose-up compose-ps \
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
	"$(PYTHON)" -m user_service.profiling.run_all --label $(LABEL)

init-db:  ## Create the Sprint II demo database (schema + default admin)
	DB_PATH="$(DB_PATH)" "$(PYTHON)" -m database.init_db

run: init-db  ## Run Service 1 locally (PORT, default 5001) with the Sprint II demo database
	DB_PATH="$(DB_PATH)" SERVICE1_PORT=$(PORT) "$(PYTHON)" -m user_service.app

package:  ## Build the sdist and wheel with PyBuilder (tests skipped)
	"$(PYB)" clean publish -x run_unit_tests -x analyze
	@ls -l target/dist/*/dist/

demo:  ## Start the Postman demo servers (ports 5031, 5032 and 5011)
	"$(PYTHON)" -m user_service.demo.servers

docker-build:  ## Build the Docker image (build context = project root)
	docker build -f Dockerfile -t $(IMAGE):$(TAG) "$(PROJECT_ROOT)"

docker-run:  ## Run one container from the image with a named volume
	docker run -d --name service1-users --env-file .env.service1 -p $(PORT):5001 \
	  -v service1-data:/data $(IMAGE):$(TAG)

docker-logs:  ## Show the logs of the stand-alone container
	docker logs --tail 40 service1-users

docker-stop:  ## Stop and remove the stand-alone container (the volume is kept)
	docker rm -f service1-users

compose-up:  ## Start Service 1 with Docker Compose (network + volume); build the image first
	$(COMPOSE) up -d

compose-ps:  ## Show the Compose containers, ports and health
	$(COMPOSE) ps

compose-down:  ## Stop the Compose stack (data volume is kept)
	$(COMPOSE) down

clean:  ## Remove build output, caches and coverage data
	rm -rf target .pytest_cache .coverage tests/__pycache__ __pycache__ profiling/__pycache__
