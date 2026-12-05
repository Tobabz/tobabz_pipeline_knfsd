#!/usr/bin/env bash
set -u
ROOT="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$ROOT" || exit 1
CID="${1:?cid}"; K="${2:?kern}"
R="${R:?R is missing - the round directory has to be given (for example R=runs/<round>)}"
N="${CONFIRM_N:-3}"
PER_RUN="${PER_RUN:-1}"
CLSKIP=$(R="$R" PAIR="$CID.$K" python3 - <<'PYCL'
import json, os, pathlib
p = (pathlib.Path(os.environ["R"])
     / "4_fuzz/reported_ledger.json")
pair = os.environ.get("PAIR") or ""
out = ""
try:
    d = json.loads(p.read_text())
except Exception:
    d = None
for c in ((d or {}).get("clusters") or []):
    if (pair in (c.get("pairs") or [])
            and str(c.get("best") or "").startswith("confirmed")):
        out = "%s · %s · ledger %s" % (c.get("cluster"), c.get("best"),
                                     str(d.get("at"))[:19])
        break
print(out)
PYCL
)
if [ -n "$CLSKIP" ] && [ "${CONFIRM_FORCE:-0}" != 1 ]; then
  echo " skipped - the cluster is already confirmed ($CLSKIP). No record is written"
  exit 0
fi
CONFIRM_RUN="${CONFIRM_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}"
export CONFIRM_RUN
echo "   the confirming run id: $CONFIRM_RUN (written on every row of the ledger - it does not mix with an older run)"
HN=$(R="$R" python3 - "$CID" "$K" <<'PY'
import json, os, pathlib, sys
cid, kern = sys.argv[1], sys.argv[2]
R = pathlib.Path(os.environ["R"])
p = R / f"4_fuzz/fuzz/{cid}.{kern}.afile_confirm.json"
if p.is_file():
    d = json.loads(p.read_text())
    s = (d.get("source_execution") or d.get("source_mutation") or "").rstrip("/")
    if s and s.split("/")[-1].isdigit():
        print(s.split("/")[-1]); raise SystemExit
a = R / f"4_fuzz/fuzz/dmesg/{cid}.{kern}.assert.jsonl"
if a.is_file():
    for l in a.read_text().splitlines():
        try:
            r = json.loads(l)
        except Exception:
            continue
        if r.get("verdict") == "reported" and isinstance(r.get("n"), int):
            print(r["n"]); raise SystemExit
j = R / f"4_fuzz/fuzz/{cid}.{kern}.jsonl"
if j.is_file():
    for l in j.read_text().splitlines():
        try:
            r = json.loads(l)
        except Exception:
            continue
        if r.get("report") == "target" and isinstance(r.get("n"), int):
            print(r["n"]); raise SystemExit
print(-1)
PY
)
if [ "${HN:--1}" -lt 0 ]; then
  echo "   (the execution that hit is not in the record - it is a slab signal. The first seed execution is used as the trigger)"
  HN=1
fi
MUT="$R/4_fuzz/mut/$CID.$K/$HN"
echo "-- $CID x $K - the seed execution that hit, $HN ($MUT)"
[ -d "$MUT" ] || { echo "there is no such execution directory - it cannot be confirmed"; exit 2; }
export PATH="$HOME/.local/bin:$PATH"

SAN_ONLY=$(R="$R" python3 - "$CID" "$K" <<'PY'
import json, os, pathlib, sys
p = (pathlib.Path(os.environ["R"])
     / f"4_fuzz/fuzz/{sys.argv[1]}.{sys.argv[2]}.json")
tr = []
if p.is_file():
    try:
        tr = (json.loads(p.read_text()) or {}).get("target_reports") or []
    except ValueError:
        tr = []
print(1 if tr and all((r.get("oracle_kind") or "sanitizer") == "sanitizer"
                      for r in tr) else 0)
PY
)
if [ "$SAN_ONLY" = 1 ]; then
  CONFIRM_ORDER="${CONFIRM_ORDER:-no traffic->alone(the exact-seed harness)->trigger}"
  echo " (a sanitizer pair - the exact-seed harness is the alone field. It does not decide confirmed:"
fi
export SAN_ONLY

run_fuzz() {
  AFILE_CONFIRM="$PWD/$MUT" CONFIRM_N="$N" NOTRAFFIC_N="$N" \
  CONFIRM_ONLY="$1" CONFIRM_I="$2" KEEP_PREV="$3" \
  CONFIRM_RUN="$CONFIRM_RUN" \
  NT_SECS="${NT_SECS:-60}" SAN_ONLY="${SAN_ONLY:-0}" \
  CONFIRM_RESET="${CONFIRM_RESET:-per run(recycle + client records + reboot)}" \
  CONFIRM_ORDER="${CONFIRM_ORDER:-no traffic->control->alone->trigger}" \
  GEN="$PWD/$R/2_gen" TEST="$PWD/$R/3_test" OUT="$PWD/$R/4_fuzz" \
  RNG_SEED=0 LAB_WORKER=0 \
    bash 4_Targeted_Fuzzing/bin/fuzz.sh "$CID" "$K" 2>&1 | tail -18
}

if [ "$PER_RUN" = 1 ]; then
  ALONE=1
  if ! python3 2_LLM_Harness_Seed_Generator/bin/assert_oracle.py --control-seed \
       "$MUT/harness.json" "$MUT/seed.json" /tmp/.ctl.$$ >/dev/null 2>&1; then
    ALONE=0
    echo "   (there is no declared control - the control run is the harness_alone. The alone phase is skipped)"
  fi
  rm -f /tmp/.ctl.$$
  KP=0
  for PH in notraffic control alone trigger; do
    [ "$PH" = alone ] && [ "$ALONE" = 0 ] && continue
    _i=0
    while [ "$_i" -lt "$N" ]; do
      _i=$((_i + 1))
      echo "---- $CID x $K  $PH $_i/$N  (rebooting and reverting on every run)"
      run_fuzz "$PH" "$_i" "$KP"
      KP=1
      mkdir -p "$R/4_fuzz/confirm/fuzz"
      printf '{"run":"%s","at":"%s","pair":"%s.%s","phase":"%s","i":%s,"reset":"recycle+cld_reset+reboot"}\n' \
        "$CONFIRM_RUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$CID" "$K" "$PH" "$_i" \
        >> "$R/4_fuzz/confirm/fuzz/$CID.$K.confirm_runs.jsonl"
    done
  done
else
  run_fuzz "" 1 0
fi

echo "-- the record"
R="$R" python3 - "$CID" "$K" <<'PY'
import json, os, pathlib, sys
R = pathlib.Path(os.environ["R"])
p = R / f"4_fuzz/fuzz/{sys.argv[1]}.{sys.argv[2]}.afile_confirm.json"
if not p.is_file():
    print("  there is no record"); raise SystemExit
d = json.loads(p.read_text())
for k in ("verdict", "why", "basis", "control_kind", "harness_alone",
          "notraffic_reported", "notraffic_runs", "notraffic_heads",
          "slab_confirm", "baseline_overlap", "trigger_reported",
          "trigger_runs", "control_reported", "control_runs",
          "reset", "order", "per_run_reboot", "harness_stamp"):
    print(f"  {k}: {str(d.get(k))[:200]}")
PY
