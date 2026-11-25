#!/bin/bash
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREP="$(cd "$HERE/.." && pwd)"
export PATH="$PREP/work/codeql/codeql:$PATH"
DB="${DB:-$PREP/work/db/analysis}"
OUT="$PREP/work/ql/out"
mkdir -p "$OUT"
cd "$HERE" || exit 1

[ -d "$DB" ] || { echo "no DB: $DB  (run bin/02_extract.sh first)"; exit 1; }

for q in "$@"; do
  echo "### $q  $(date +%T)"
  /usr/bin/time -f "  wall %e s  maxrss %M KB" \
    codeql query run --database="$DB" --additional-packs=. --threads=0 --ram=4500 \
      --output="$OUT/$q.bqrs" "$q.ql" 2>&1 | grep -vE "^(Resolving|Finished|Merging|WARNING)" | tail -5
  if [ -f "$OUT/$q.bqrs" ]; then
    codeql bqrs decode --format=csv --output="$OUT/$q.csv" "$OUT/$q.bqrs" 2>&1 | tail -2
    echo "  rows: $(($(wc -l < "$OUT/$q.csv") - 1))"
  else
    echo "  FAILED"
  fi
done
echo "### done $(date +%T)"
