#!/usr/bin/env bash
set -euo pipefail

# Portable wrapper around scripts/gpui-supervisor.py
TEST_NAME="${1:-}"
MODE="${2:-headless}"
TIMEOUT="${3:-60}"

if [ -z "$TEST_NAME" ]; then
    echo "Usage: $0 <test_name> [headless|graphical] [timeout_seconds]" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

python3 "$SCRIPT_DIR/gpui-supervisor.py" --test "$TEST_NAME" --mode "$MODE" --timeout "$TIMEOUT"
