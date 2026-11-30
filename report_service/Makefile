PYTHON ?= python
PYB ?= pyb

.PHONY: install build test clean package profile
install:
	$(PYTHON) -m pip install -r ../requirements.txt -r requirements-container.txt -r requirements-dev.txt
build:
	$(PYB) build_service
test:
	$(PYB) test_service
package:
	$(PYB) package_service
clean:
	$(PYB) clean
profile:
	cd .. && $(PYTHON) -m tools.profile_services report
