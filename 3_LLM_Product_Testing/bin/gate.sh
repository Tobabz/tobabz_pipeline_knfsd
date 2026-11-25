#!/usr/bin/env bash
set -uo pipefail
S3="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S3/.." && pwd)"
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
GEN="${GEN:?GEN is missing - the round 2_gen has to be given}"
S1="${S1:-$ROOT/1_LLM_With_Static_Analyzer}"
FOR_S2="${FOR_S2:?FOR_S2 is missing - the round 1_llm/pool/export/for_s2.jsonl has to be given}"
[ -f "$FOR_S2" ] && FOR_S2="$(cd "$(dirname "$FOR_S2")" && pwd)/$(basename "$FOR_S2")"
[ -n "${FOR_S2:-}" ] && [ -f "$FOR_S2" ] || {
  echo "could not find for_s2.jsonl ($S1/out/*/pool/export/) - set it with FOR_S2" >&2
  exit 2
}
MAX="${MAX:-3}"
FLAKE_MAX="${FLAKE_MAX:-2}"
OUT="${OUT:?OUT is missing - the round 3_test has to be given}"

cid="${1:?the candidate id}"
mkdir -p "$OUT/gate" "$OUT/retry_prompts"
LOG="$OUT/gate/$cid.jsonl"

STAMP="$(python3 - "$S2" "$GEN/out/gen/$cid.json" <<'PYSTAMP'
import importlib.util, pathlib, sys
try:
    s2 = pathlib.Path(sys.argv[1])
    spec = importlib.util.spec_from_file_location("_p2", s2 / "bin/provenance.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    print(m.attempt_stamp(sys.argv[2]))
except Exception:
    print("")
PYSTAMP
)"

record() {
  python3 - "$LOG" "$1" "$2" "$3" "$STAMP" <<'PY'
import datetime, json, sys
log, attempt, gate, why, stamp = (sys.argv[1], int(sys.argv[2]), sys.argv[3],
                                  sys.argv[4], sys.argv[5])
with open(log, "a") as f:
    f.write(json.dumps({"at": datetime.datetime.now().astimezone().isoformat(),
                        "attempt": attempt, "gate": gate, "why": why or None,
                        "stamp": stamp or None},
                       ensure_ascii=False) + "\n")
PY
}

restore_best() {
  [ -f "$GEN/harness/$cid.json" ] && return 0
  python3 - "$OUT/attempts/$cid" "$GEN" "$cid" <<'PY'
import json, pathlib, shutil, sys
adir, gen, cid = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
best, rank = None, None
for d in sorted(adir.glob("*/*")):
    h, sd = d / "harness.json", d / "seed.json"
    if not (h.is_file() and sd.is_file()):
        continue
    try:
        r = json.loads((d / "reach.json").read_text())
    except Exception:
        r = {}
    try:
        n = int(d.name)
    except ValueError:
        continue
    k = (2 if r.get("gate") == "pass" else 1 if r.get("drove_path") else 0,
         d.parent.name, n)
    if rank is None or k > rank:
        best, rank = d, k
if best is None:
    print("  there is no attempt to bring back (not one harness was kept)")
    raise SystemExit
(gen / "harness").mkdir(parents=True, exist_ok=True)
(gen / "seeds" / cid).mkdir(parents=True, exist_ok=True)
shutil.copyfile(best / "harness.json", gen / "harness" / f"{cid}.json")
shutil.copyfile(best / "seed.json", gen / "seeds" / cid / "0001.json")
lvl = {2: "gate=pass", 1: "drove the path", 0: "did not drive the path"}[rank[0]]
print(f"  brought back the attempt that got furthest: {best.parent.name}/{best.name} ({lvl})")
PY
}

restore_reach() {
  [ -f "$R" ] && return 1
  mkdir -p "$OUT/reach"
  RR_WHY="$1" python3 - "$OUT/attempts/$cid" "$R" "$cid" <<'PY'
import json, os, pathlib, sys
adir, out, cid = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
best, rank = None, None
for d in sorted(adir.glob("*/*")):
    p = d / "reach.json"
    if not p.is_file():
        continue
    try:
        r = json.loads(p.read_text())
    except Exception:
        continue
    try:
        n = int(d.name)
    except ValueError:
        continue
    k = (2 if r.get("gate") == "pass" else 1 if r.get("drove_path") else 0,
         int(r.get("reached_n") or 0), d.parent.name, n)
    if rank is None or k > rank:
        best, rank = (f"attempts/{d.parent.name}/{d.name}", r), k
for q in sorted((out.parent / "prev").glob(cid + ".*.json")):
    try:
        r = json.loads(q.read_text())
    except Exception:
        continue
    k = (2 if r.get("gate") == "pass" else 1 if r.get("drove_path") else 0,
         int(r.get("reached_n") or 0), q.name, 0)
    if rank is None or k > rank:
        best, rank = (f"reach/prev/{q.name}", r), k
if best is None or rank[0] < 1:
    print('  there is no measurement to bring back (neither a pass nor one that drove the path) - it is not given S4 eligibility')
    raise SystemExit(1)
src, r = best
lvl = 'pass' if rank[0] == 2 else 'drove the path(partial)'
r['restored_from'] = src
r['restored_why'] = (f'**the previous measurement was {lvl} (stamped)** - this time ('
                     + os.environ.get('RR_WHY', '?')
                     + ') no new measurement was obtained, so the previous one was brought back. It is not a '
                       "measurement of the present facility, so it is not counted as 'measured again'.")
out.write_text(json.dumps(r, ensure_ascii=False, indent=1) + "\n")
print("  brought back the previous measurement: " + r["restored_from"] + f" ({lvl}) - S4 eligibility kept")
PY
}

queue() {
  restore_best
  restore_reach "gave up (bringing back the measurement that got furthest)" || true
  python3 - "$OUT/gate/given_up.jsonl" "$cid" "$1" "$2" "$LOG" <<'PY'
import datetime, json, os, sys
q, cid, kind, why, log = sys.argv[1:6]
hist = []
if os.path.exists(log):
    hist = [json.loads(l) for l in open(log) if l.strip()]
with open(q, "a") as f:
    f.write(json.dumps({"at": datetime.datetime.now().astimezone().isoformat(),
                        "cand_id": cid, "kind": kind, "why": why,
                        "attempts": hist}, ensure_ascii=False) + "\n")
print(f"    → {q}")
PY
}

GATETAG="$(date -u +%Y%m%dT%H%M%SZ)"
R="$OUT/reach/$cid.json"

OFFP="$OUT/../off_profile/$cid.json"
if [ -f "$OFFP" ]; then
  echo "(x) $cid is outside the target profile - it is not measured (this is not a failure)"
  python3 -c "import json;print('   ', json.load(open('$OFFP'))['why'][:200])"
  exit 1
fi

PRIOR=0
if [ -f "$LOG" ] && [ -n "$STAMP" ]; then
  PRIOR=$(python3 - "$LOG" "$STAMP" <<'PY'
import json, sys
m = 0
for l in open(sys.argv[1]):
    l = l.strip()
    if not l:
        continue
    try:
        r = json.loads(l)
    except ValueError:
        continue
    if r.get("gate") in ("error", "restamped", "build_rejected"):
        continue
    if r.get("stamp") != sys.argv[2]:
        continue

    a = r.get("attempt")
    if isinstance(a, int) and a > m:
        m = a
print(m)
PY
)
fi
PRIOR=${PRIOR:-0}
if [ "${REGEN_ONCE:-0}" = 1 ]; then
  MAX=$((PRIOR + 2))
  echo "   (this pass uses the feedback once only - MAX=$MAX, cumulative $PRIOR)"
fi
if [ "$PRIOR" -ge "$MAX" ]; then
  echo "!! $cid has already used $PRIOR/$MAX cumulative tries **on the same input** - DISCARD"
  queue "DISCARD" "it did not pass even after $PRIOR cumulative tries under the same provenance stamp (an older attempt under a different stamp is not counted)"
  exit 1
fi
[ "$PRIOR" -gt 0 ] && echo "   (cumulative) $PRIOR previous tries - counting from $((PRIOR+1))"



_PREP0="${PREP:-$ROOT/0_Pipeline_Preparation}"
_LOC="$(FOR_S2="$FOR_S2" CID="$cid" POOL="$GEN/../1_llm/pool/candidates.jsonl" \
  python3 - <<'PYLOC'
import json, os, pathlib
cid = os.environ["CID"]
for src in (os.environ.get("FOR_S2"), os.environ.get("POOL")):
    p = pathlib.Path(src or "")
    if not p.is_file():
        continue
    for l in p.read_text(errors="replace").splitlines():
        if not l.strip():
            continue
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if str(r.get("cand_id")) == cid:
            loc = (((r.get("hypothesis") or {}).get("location")
                    or r.get("location") or {}).get("file") or "")
            if loc:
                print(loc)
                raise SystemExit
print("")
PYLOC
)"
if [ -n "$_LOC" ] && ! python3 "$_PREP0/bin/scopelib.py" ok "$_PREP0" "$_LOC" \
     >/dev/null 2>&1; then
  echo "(x) $cid is outside the S0 scope ($_LOC) - it is not measured"
  record 0 "out_of_scope" "the location $_LOC is outside the S0 scope"
  exit 0
fi

if python3 "$S2/bin/off_profile.py" --static "$cid" "$OUT/../off_profile" \
     "$FOR_S2" "$GEN/harness/$cid.json" >/dev/null 2>&1; then
  echo "(x) $cid is outside the target profile (the static check) - it is not measured (this is not a failure)"
  python3 -c "import json;print('   ', json.load(open('$OFFP'))['why'][:220])"
  record "$((PRIOR + 1))" "off_profile" "outside the target profile - see off_profile/$cid.json"
  queue "off_profile" "outside the target profile (a feature that needs a server setting, a version that is off, a link-layer input) - it was not shaken and this is not a refutation"
  exit 1
fi

regen() {
  local n="$1" rtag="$2" P d EF
  EF="${EFFORT:-medium}"
  if [ "$n" -ge "$MAX" ]; then
    EF=xhigh
    echo " ^ the last feedback - raising the effort to xhigh"
  fi
  echo "  the feedback prompt"
  P="$OUT/retry_prompts/$cid.$n.md"
  if ! GEN="$GEN" OUT="$OUT" python3 "$S3/bin/retry_prompt.py" "$cid" --attempt "$n" --out "$P" 2>&1 \
       | sed 's/^/    /'; then
    record "$n" "error" "the feedback prompt failed"
    queue "retry_prompt_failed" "retry_prompt.py failed"; exit 1
  fi
  d="$GEN/out/gen_retry/$cid/$n"
  rm -rf "$d"; mkdir -p "$d/in"
  cp "$P" "$d/in/$cid.md"
  echo "  regenerating"
  if ! ( cd "$S2" && EFFORT="$EF" bash bin/run_gen.sh "$d/in" "$d" ) 2>&1 | sed 's/^/    /'; then
    record "$n" "error" "the regeneration failed"
    queue "llm_call_failed" "the feedback call failed (connection or limit) - **it is not a give-up but a candidate to call again**. See that call's row in tokens.jsonl and gen_retry/*/failures.jsonl"; exit 1
  fi
  [ -s "$d/$cid.json" ] || { echo "the regeneration failed" >&2
                             record "$n" "error" "there is no regeneration output"
                             queue "llm_call_failed" "the feedback call gave no answer - **it is not a give-up but a candidate to call again**"; exit 1; }
  cp "$d/$cid.json" "$GEN/out/gen/$cid.json"
  echo "  building"
  ( cd "$S2" && python3 bin/build_harness.py "$FOR_S2" "$d" "$GEN" ) 2>&1 \
    | sed 's/^/    /'
  if [ ! -f "$GEN/harness/$cid.json" ] && [ ! -f "$GEN/out/build/$cid.json" ]; then
    pw=$(python3 - "$GEN/parked/parked.jsonl" "$cid" <<'PY'
import json, os, sys
f, cid = sys.argv[1], sys.argv[2]
if os.path.exists(f):
    for l in open(f):
        l = l.strip()
        if not l:
            continue
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("cand_id") == cid:
            print((r.get("detail") or r.get("why") or "")[:300].replace(chr(10), " "))
            break
PY
)
    if [ -n "$pw" ]; then
      restore_best
      echo "  (pause) S2 wrote it as held back - it is not measured (this is not a failure)"
      echo "     $pw"
      record "$n" "parked" "$pw"
      exit 1
    fi
    record "$n" "error" "the build failed"
    queue "build_failed" "build_harness.py left neither a harness nor a refusal record"
    exit 1
  fi
}

BREJ_MAX="${BREJ_MAX:-3}"
brej=0
n=$((PRIOR + 1))
while [ "$n" -le "$MAX" ]; do
  echo "==== $cid try $n/$MAX"
  if [ -f "$GEN/harness/$cid.json" ]; then
    flake=0
    restamp=0
    while :; do
      PREVR=""
      if [ -f "$R" ]; then
        mkdir -p "$OUT/reach/prev"
        PREVR="$OUT/reach/prev/$cid.$(date -u +%Y%m%dT%H%M%SZ).json"
        cp -f "$R" "$PREVR"
      fi
      rm -f "$R" "$OUT/run/$cid.json"
      bash "$S3/bin/measure.sh" "$cid" 2>&1 | sed 's/^/  /'
      st=${PIPESTATUS[0]}
      if [ "$st" -eq 5 ]; then
        echo "  (x) outside the target profile - it is not measured (this is not a failure)"
        record "$n" "off_profile" "outside the target profile - see off_profile/$cid.json"
        queue "off_profile" "outside the target profile (RDMA, or an IP or link layer that is not in the default profile) - it was not shaken and this is not a refutation"
        exit 1
      fi
      if [ "$st" -eq 6 ] && [ "$restamp" = 0 ]; then
        restamp=1
        echo "  (retry) the provenance stamp differs from the current builder - rebuilding the harness and measuring again"
        _one="$GEN/out/gen_one/$cid"
        rm -rf "$_one"; mkdir -p "$_one"
        cp -f "$GEN/out/gen/$cid.json" "$_one/$cid.json" 2>/dev/null || true
        if [ -f "$GEN/out/gen/s2_answer/$cid.json" ]; then
          mkdir -p "$_one/s2_answer"
          cp -f "$GEN/out/gen/s2_answer/$cid.json" "$_one/s2_answer/" || true
        fi
        ( cd "$S2" && python3 bin/build_harness.py "$FOR_S2" "$_one" "$GEN" ) \
          2>&1 | tail -3 | sed 's/^/     /'
        record "$n" "restamped" "provenance stamp mismatch - the harness was rebuilt"
        continue
      fi
      if [ "$st" -ne 0 ] || [ ! -f "$R" ]; then
        echo "  the measurement failed (measure.sh exit $st) - it is not the agent's fault" >&2
        record "$n" "error" "measure.sh exit $st"
        if [ -n "${PREVR:-}" ] && [ -f "$PREVR" ]; then
          restore_best || true
          cp -f "$PREVR" "$R"
          echo "  the record from before the measurement is left as it is ($(basename "$PREVR")) - a failure of the machine's making is not a give-up"
          record "$n" "kept_prev" "measure.sh exit $st - keeping the record from before the measurement (it does not go into given_up)"
          exit 1
        fi
        if restore_reach "measure.sh exit $st"; then
          queue "measure_failed" "measure.sh ended with exit $st - bringing back the previous measurement (a pass stamp) to keep S4 eligibility"
          exit 0
        fi
        queue "measure_failed" "measure.sh ended with exit $st"; exit 1
      fi
      fw=$(python3 -c "import json;print(json.load(open('$R')).get('gate_why') or '')")
      if [ "$flake" -lt "$FLAKE_MAX" ] && printf '%s' "$fw" | grep -qE \
         'Errno (98|99)|Cannot assign requested address|Address already in use|privileged port \(600-1023\)'; then
        flake=$((flake + 1))
        F="$OUT/attempts/$cid/$GATETAG/$n.flake$flake"
        mkdir -p "$F"
        cp "$R" "$F/reach.json" 2>/dev/null || true
        cp "$OUT/run/$cid.json" "$F/run.json" 2>/dev/null || true
        record "$n" "transport_flake" "$fw"
        echo "  (retry) a transient transport or address failure - measuring again without spending try $n ($flake/$FLAKE_MAX)"
        echo "     $fw"
        continue
      fi
      break
    done
    A="$OUT/attempts/$cid/$GATETAG/$n"
    mkdir -p "$A"
    for src_dst in "$R:reach.json" "$OUT/run/$cid.json:run.json" \
                   "$GEN/out/gen/$cid.json:gen.json" \
                   "$GEN/harness/$cid.json:harness.json" \
                   "$GEN/seeds/$cid/0001.json:seed.json"; do
      s_="${src_dst%%:*}"; d_="${src_dst##*:}"
      cp "$s_" "$A/$d_" || { echo "  could not keep the history: $s_ -> $A/$d_" >&2
                             record "$n" "error" "the history copy failed: $s_"
                             queue "history_copy_failed" "cp $s_ failed"; exit 1; }
    done
    gate=$(python3 -c "import json;print(json.load(open('$R'))['gate'])")
    why=$(python3 -c "import json;print(json.load(open('$R')).get('gate_why') or '')")
  else
    B="$GEN/out/build/$cid.json"
    [ -f "$B" ] || { echo "neither a harness nor a build refusal record: $cid" >&2
                     record "$n" "error" "no harness and no build record"
                     queue "no_harness" "run build_harness.py first"; exit 1; }
    why=$(python3 -c "import json;print(json.load(open('$B'))['why'])")
    brej=$((brej + 1))
    record "$n" "build_rejected" "$why"
    echo "  (x) the build refused it statically ($brej/$BREJ_MAX) - no measurement budget is spent"
    echo "     $why"
    if [ "$brej" -ge "$BREJ_MAX" ]; then
      echo "  !! refused $brej/$BREJ_MAX - it never got into a measurement once"
      queue "build_rejected" "$why"
      exit 1
    fi
    regen "$n" build || exit 1
    continue
  fi
  record "$n" "$gate" "$why"
  if [ "$gate" = "pass" ]; then
    echo "  (ok) $cid passed (try $n) - as far as the reach. The oracle verdict is made separately by judge.py"
    exit 0
  fi
  if [ "$gate" = "blocked" ]; then
    echo "  (pause) $cid does not meet the lab's premise - $why"
    echo "     it is not the agent's fault, so it is not regenerated"
    queue "lab_precondition" "$why"
    exit 1
  fi
  echo "  ✘ $gate — $why"
  if [ "$gate" = "regenerate" ] && [ "$n" -gt 1 ]; then
    same=$(python3 - "$OUT/attempts/$cid/$GATETAG" "$n" <<'PY'
import json, pathlib, sys
d, n = pathlib.Path(sys.argv[1]), int(sys.argv[2])
a, b = d / str(n) / "reach.json", d / str(n - 1) / "reach.json"
if not (a.exists() and b.exists()):
    print("no"); raise SystemExit
x, y = json.loads(a.read_text()), json.loads(b.read_text())
m = sorted(x.get("missing") or [])
print("yes" if (m and x.get("drove_path") and y.get("drove_path")
                and m == sorted(y.get("missing") or [])) else "no")
PY
)
    if [ "$same" = "yes" ]; then
      record "$n" "record_path_wrong" "$why"
      if [ "$n" -ge "$MAX" ]; then
        echo "  (pause) it broke off at the same place again - all $MAX cumulative tries are used up"
        echo "     the path on the record side is wrong (back to S1)"
        queue "record_path_wrong" "$why"
        exit 1
      fi
      echo "  (retry) it broke off at the same place again - the record's path is wrong."
      echo "     the tries that are left use **another procedure or another order** (the make-up of the steps is not fixed)"
    fi
  fi
  if [ "$n" -eq "$MAX" ]; then
    if [ "${REGEN_ONCE:-0}" = 1 ]; then
      echo "  (retry) the first try is used - tries 2 and 3 call again **only for a candidate whose reach grew** (not a DISCARD)"
      restore_best || true
      restore_reach "the first try is used (bringing back the measurement that got furthest)" || true
      record "$n" "regenerate_once" "$why"
      exit 0
    fi
    echo "  !! all $MAX cumulative tries failed - **DISCARD** (it is not sent to S4)"
    queue "DISCARD" "$why"
    exit 1
  fi
  regen "$n" measure || exit 1
  n=$((n + 1))
done
