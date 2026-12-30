.PHONY: install deploy verify stop test audit report clean

PYTHON ?= python

install:
	$(PYTHON) -m pip install -e ".[dev]"

deploy:
	./scripts/deploy.sh

verify:
	./scripts/verify.sh

stop:
	./scripts/stop.sh

test:
	$(PYTHON) -m compileall -q packages tests
	$(PYTHON) -m pytest -v

audit:
	$(PYTHON) -m bandit -r packages -ll -ii
	$(PYTHON) -m optimus_prime_cli --audit-containers
	$(PYTHON) -m optimus_prime_cli --sbom

report:
	$(PYTHON) -m optimus_prime_cli --export-report reports/optimus-report.html

clean:
	./scripts/stop.sh
	$(PYTHON) -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in [pathlib.Path('reports'), pathlib.Path('.pytest_cache')]]"
