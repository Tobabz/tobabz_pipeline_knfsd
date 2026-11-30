#!/usr/bin/env bash
set -euo pipefail
S2="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S2/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
SRC="${SRC:-${KERNEL_SRC:-$PREP/work/src/linux-7.4-rc4}}"
XDRGEN="${XDRGEN:-$SRC/tools/net/sunrpc/xdrgen}"
PY="${PY:-$PREP/work/venv/bin/python}"
KX="$SRC/Documentation/sunrpc/xdr"
O="$S2/out/xdr"

[ -x "$PY" ] || PY=python3
"$PY" -c 'import lark, interegular' 2>/dev/null || {
  echo "lark and interegular are missing - they are only needed at generation time: $PY -m pip install lark interegular" >&2
  exit 2; }
[ -d "$XDRGEN/grammars" ] || { echo "the kernel grammars are missing: $XDRGEN/grammars" >&2; exit 2; }

mkdir -p "$O"
export PREP XDRGEN
cd "$S2"
run() { echo "  $1"; PREP="$PREP" XDRGEN="$XDRGEN" "$PY" bin/xdr_tables.py "$O/$1" "${@:2}"; }

echo "-- generating the wire format tables"
run nlm.json      "$KX/nlm3.x" "$KX/nlm4.x"
run nfs4.json     xdr/nfs4_base.x xdr/nfs4_prot.x xdr/nfs4_42.x xdr/rpc_auth.x
run nfs3.json     xdr/nfs3.x xdr/nfs3_fixups.x xdr/nfsacl3.x
run mount1.json   xdr/mount1.x

echo "-- the NFSv4 op table (from the kernel dispatch table)"
SRC="$SRC" "$PY" bin/nfs4_tables.py "$O/nfs4_ops.json"

echo "-- provenance"
"$PY" bin/provenance.py
ls -1 "$O"
