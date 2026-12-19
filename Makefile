.PHONY: install dev test cov fixtures lint clean doctor
PY ?= python3
VENV ?= .venv

dev:            ## create .venv and install in editable mode with test extras
	$(PY) -m venv $(VENV) && . $(VENV)/bin/activate && pip install -U pip "setuptools<81" && pip install -e ".[test,e01,lief]"

install:        ## system-wide install for Kali (apt + venv + launcher)
	./scripts/install.sh

test:           ## run the test-suite
	. $(VENV)/bin/activate && python -m pytest -p no:cacheprovider --no-cov

cov:            ## tests with coverage report
	. $(VENV)/bin/activate && python -m pytest -p no:cacheprovider --cov=pydisk --cov-report=term-missing:skip-covered --cov-report=html

fixtures:       ## rebuild synthetic images (needs root for ntfs-3g/FUSE, mkntfs, mkfs.ext4, mkfs.vfat, mkfs.exfat, ewfacquire)
	. $(VENV)/bin/activate && python tests/synth.py /tmp/pydisk-fixtures && for f in /tmp/pydisk-fixtures/*.raw /tmp/pydisk-fixtures/*.E01; do gzip -9 -c $$f > tests/fixtures/$$(basename $$f).gz; done

doctor:
	. $(VENV)/bin/activate && pydisk doctor

clean:
	rm -rf build dist *.egg-info .pytest_cache htmlcov .coverage
