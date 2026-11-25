#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"
export PYTHONHASHSEED=0
exec "$WORK/venv/bin/python" "$PREP/bin/surface.py" "$PREP" "$@"
