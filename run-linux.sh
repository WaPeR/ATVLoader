#!/usr/bin/env bash
set -euo pipefail

if [[ $(uname -s) != Linux || $EUID -eq 0 ]]; then
    echo 'Run ./run-linux.sh as a regular user on Linux.' >&2
    exit 1
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if ! python3 -c 'import sys; import tkinter; sys.exit(sys.version_info < (3, 10))'; then
    echo 'Install Python 3.10+ and Tkinter (python3-tk on Debian/Ubuntu).' >&2
    exit 1
fi

if [[ ! -x .venv/bin/python || ! -f .venv/pyvenv.cfg ]]; then
    if ! python3 -m venv .venv; then
        echo 'Install Python venv support (python3-venv on Debian/Ubuntu).' >&2
        exit 1
    fi
fi

if [[ ! -f .venv/.atvloader-requirements ]] ||
   ! cmp -s requirements.txt .venv/.atvloader-requirements; then
    .venv/bin/python -m pip install -r requirements.txt
    cp -- requirements.txt .venv/.atvloader-requirements
fi

exec .venv/bin/python atvloader.py
