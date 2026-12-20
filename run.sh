#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Setting up the virtual environment..."
  python3 -m venv .venv
  .venv/bin/pip install --quiet --upgrade pip
  .venv/bin/pip install --quiet -r requirements.txt
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Root privileges are required to scan and block devices. Elevating with sudo..."
  exec sudo .venv/bin/python app.py "$@"
fi

exec .venv/bin/python app.py "$@"
