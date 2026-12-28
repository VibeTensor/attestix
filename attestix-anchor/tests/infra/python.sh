#!/bin/sh
# Build the native wheel into the container venv and run the Python tests
# with coverage. Run through tests/infra/run.sh so the local infra is up.
set -eu
cd "$(dirname "$0")/../../.."
pip install -q ./crates/attestix-py
pip install -q -e . --no-deps
python -m pytest -q -p no:cacheprovider tests/unit/test_anchoring.py tests/unit/test_log_privacy.py tests/unit/test_checkpoints.py \
  --cov=attestix.audit.anchoring --cov-report=term-missing "$@"
