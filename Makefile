.PHONY: install dev test lint bench clean

install:
	pip install -e .

dev:
	pip install -e ".[dev,bench]"

test:
	python -m pytest tests/ -v --tb=short

test-cov:
	python -m pytest tests/ --cov=cryptopioneer --cov-report=term-missing

lint:
	ruff check cryptopioneer/ tests/
	mypy cryptopioneer/

bench:
	python -m cryptopioneer.benchmarks.runner

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	rm -rf build dist .pytest_cache .coverage htmlcov
