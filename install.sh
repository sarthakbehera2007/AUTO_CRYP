#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 was not found. Install Python 3.10 or newer." >&2
  exit 1
fi

PYTHON_VERSION="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' ; then
  :
else
  echo "Error: Python 3.10+ is required; found ${PYTHON_VERSION}." >&2
  exit 1
fi

python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/python" -m pip install "${PROJECT_DIR}"

cat <<EOF

CryptoAuto installed in ${VENV_DIR}
Activate it with:
  source ${VENV_DIR}/bin/activate
cryptoauto --help
EOF
