#!/bin/bash

PREP="${PREP:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
WORK=$PREP/work
SRC="${KERNEL_SRC:-$WORK/src/linux-7.4-rc4}"
CODEQL=$WORK/codeql/codeql/codeql
export PATH=$WORK/codeql/codeql:$PATH

KMAKE=(make -C "$SRC" CC=clang HOSTCC=clang LLVM_IAS=1)

SCOPE_JSON=$PREP/scope.json
[ -f "$SCOPE_JSON" ] || { echo "FAIL: no scope.json - it is the single source of the scope" >&2; exit 1; }
mapfile -t SURFACE_DIRS < <(python3 -c '
import json,sys
print("\n".join(json.load(open(sys.argv[1]))["dirs"]))' "$SCOPE_JSON")
mapfile -t SURFACE_FILES < <(python3 -c '
import json,sys
for f in json.load(open(sys.argv[1]))["files"]:
    print(f[:-2] + ".o" if f.endswith(".c") else f)' "$SCOPE_JSON")
[ ${#SURFACE_DIRS[@]} -gt 0 ] || { echo "FAIL: scope.json has an empty dirs" >&2; exit 1; }

die() { echo "FAIL: $*" >&2; exit 1; }
log() { echo "[$(date +%H:%M:%S)] $*"; }
