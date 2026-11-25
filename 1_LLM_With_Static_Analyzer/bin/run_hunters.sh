#!/usr/bin/env bash
set -uo pipefail
S1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bdir="${1:?bundle dir}"; obase="${2:?out base}"; shift 2
agents=("$@"); [ ${#agents[@]} -eq 0 ] && agents=(memory lifetime concurrency)

for a in "${agents[@]}"; do
  echo "=== $a ==="
  LABEL="${LABEL:-experiment}" PAR="${PAR:-3}" \
    bash "$S1/bin/run_codex.sh" hunt "$bdir" "$obase/$a" "$a"
done

echo
echo "=== total ==="
for a in "${agents[@]}"; do
  n=$(ls "$obase/$a"/*.json 2>/dev/null | grep -v run.json | wc -l)
  echo "  $a: $n"
done
