#!/usr/bin/env bash
set -uo pipefail
S3="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S3/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
LAB_JSON="${LAB_JSON:-$PREP/lab.json}"
KERNEL="${KERNEL:-gcov}"
export LAB_JSON

LAB_KERNEL="$KERNEL" . "$PREP/probes/labssh.sh" || exit 75

fail() {
  echo "!! S3 ENVIRONMENT BLOCKER: $*" >&2
  exit 75
}

addresses="$(cli 'ip -4 -o addr show dev ens4' 2>/dev/null)" \
  || fail "the client lab interface ens4 could not be read"
for address in 10.0.0.2/16 10.0.0.3/16 10.0.1.2/16; do
  printf '%s\n' "$addresses" | grep -Fq " $address " \
    || fail "the client lab interface ens4 is missing $address"
done
cli 'rpcinfo -p 10.0.0.1 >/dev/null' 2>/dev/null \
  || fail "the client cannot query rpcbind at 10.0.0.1"
echo "  S3 lab preflight: client IPv4 addresses and 10.0.0.1 rpcbind are ready"
