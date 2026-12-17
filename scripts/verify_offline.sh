#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH=src
python3 tools/check_repo_hygiene.py
python3 tools/check_lint.py
python3 tools/run_tests.py
python3 tools/check_numbers.py
echo "Offline verification complete."
