#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"
exec "$WORK/venv/bin/python" "$PREP/bin/verify.py" "$PREP" "$@"
