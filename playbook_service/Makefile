PYTHON ?= python
PYB ?= pyb

.PHONY: install build test clean package

install:
	$(PYTHON) -m pip install -r ../requirements.txt -r requirements-dev.txt -r requirements-container.txt

build:
	$(PYB) s9_build

test:
	$(PYB) s9_test

clean:
	$(PYB) clean

package:
	$(PYB) s9_package
