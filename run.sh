#!/usr/bin/env bash
# HUSH//NET Guardian launcher.
# Prefers `uv run`; falls back to the system python with PYTHONPATH=src.
set -euo pipefail
cd "$(dirname "$0")"

if command -v uv >/dev/null 2>&1 && [ -f uv.lock ]; then
  exec uv run hushnet "$@"
fi

export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m hushnet "$@"
