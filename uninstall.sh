#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rm -rf "${PROJECT_DIR}/.venv"
echo "Removed ${PROJECT_DIR}/.venv"
