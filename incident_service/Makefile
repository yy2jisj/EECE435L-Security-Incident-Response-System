PYTHON ?= python
PYB ?= pyb

.PHONY: install build test clean package

install:
	$(PYTHON) -m pip install -r ../requirements.txt -r requirements-dev.txt -r requirements-container.txt

build:
	$(PYB) s3_build

test:
	$(PYB) s3_test

clean:
	$(PYB) clean

package:
	$(PYB) s3_package
