#!/usr/bin/env bash
# usage: ./run-all-linux.sh [fast|full|bench]   (default: full)
set -euo pipefail
cd "$(dirname "$0")"
command -v cargo >/dev/null || { echo "FAIL: Cargo toolchain not installed"; exit 1; }
command -v python3 >/dev/null || { echo "FAIL: Python 3.11+ not installed"; exit 1; }
exec python3 scripts/run_all.py "${1:-full}"
