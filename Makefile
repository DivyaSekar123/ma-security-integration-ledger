PYTHON ?= python3
export PYTHONPATH := src

.PHONY: hygiene lint test experiments receipts verify charts demo clean

hygiene:
	$(PYTHON) tools/check_repo_hygiene.py

lint:
	$(PYTHON) tools/check_lint.py

test:
	$(PYTHON) tools/run_tests.py

experiments:
	$(PYTHON) experiments/run_all.py

receipts:
	$(PYTHON) tools/collect_metrics.py
	$(PYTHON) tools/check_numbers.py

verify: hygiene lint test
	$(PYTHON) tools/check_numbers.py

charts:
	$(PYTHON) tools/render_diagrams.py
	$(PYTHON) tools/render_charts.py
	$(PYTHON) tools/render_social_preview.py
	$(PYTHON) tools/render_explorer.py

demo:
	$(PYTHON) tools/record_demo.py

clean:
	rm -rf junit.xml coverage.json .pytest_cache .ruff_cache
