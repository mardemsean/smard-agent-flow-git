#!/usr/bin/env bash
# Superseded by cross-platform rewrite-clear/tests/test_ste_check.py (52 self-contained fixtures).
set -eu
PY_BIN="${PYTHON:-$(command -v python3 || command -v python)}"
exec "$PY_BIN" -I -B "$(cd "$(dirname "$0")/../../rewrite-clear/tests" && pwd)/test_ste_check.py"
