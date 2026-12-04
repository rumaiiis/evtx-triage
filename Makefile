.PHONY: install test lint clean

install:
	pip install -e ".[dev]"

test:
	pytest -v

lint:
	flake8 src/evtx_triage/ tests/
	mypy src/evtx_triage/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .mypy_cache dist build *.egg-info

docs:
	mkdocs serve

docs-deploy:
	mkdocs gh-deploy --force
