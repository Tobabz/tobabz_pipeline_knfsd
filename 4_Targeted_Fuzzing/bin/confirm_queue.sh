#!/usr/bin/env bash
set -u
ROOT="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$ROOT" || exit 1
R="${R:?R is missing - the round directory has to be given (for example R=runs/<round>)}"
RUNS_DIR="${RUNS_DIR:-$ROOT/runs}"; export RUNS_DIR
LED="$R/4_fuzz/reported_ledger.json"
python3 bin/acceptance.py --round "$(basename "$R")" --reported-ledger >/dev/null || exit 1
mapfile -t PAIRS < <(python3 - "$LED" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d.get("confirm_queue") or []:
    print(r["pair"])
PY
)
echo "== ${#PAIRS[@]} pairs to confirm"
for pair in "${PAIRS[@]}"; do
  cid="${pair%.*}"; kern="${pair##*.}"
  echo "################ $pair"
  bash 0_Pipeline_Preparation/vm/run-lab.sh up "$kern" >/dev/null 2>&1
  R="$R" bash 4_Targeted_Fuzzing/bin/confirm_pair.sh "$cid" "$kern" \
    || echo "  !! $pair - the confirming run did not get to the end"
done
echo "== the ledger again"
python3 bin/acceptance.py --round "$(basename "$R")" --reported-ledger
