PYTHON ?= python
PYB ?= pyb

.PHONY: install build test clean package

install:
	$(PYTHON) -m pip install -r ../requirements.txt -r requirements-dev.txt -r requirements-container.txt

build:
	$(PYB) s8_build

test:
	$(PYB) s8_test

clean:
	$(PYB) clean

package:
	$(PYB) s8_package
