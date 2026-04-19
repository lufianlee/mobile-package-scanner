#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

pip install -q -e .
mkdir -p data

exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --reload
