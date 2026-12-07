#!/usr/bin/env bash
set -uo pipefail
S3="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S3/.." && pwd)"
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
GEN="${GEN:?GEN is missing - the round 2_gen has to be given}"
GEN="$(cd "$GEN" && pwd)"
S1="${S1:-$ROOT/1_LLM_With_Static_Analyzer}"
FOR_S2="${FOR_S2:?FOR_S2 is missing - the round 1_llm/pool/export/for_s2.jsonl has to be given}"
[ -f "$FOR_S2" ] && FOR_S2="$(cd "$(dirname "$FOR_S2")" && pwd)/$(basename "$FOR_S2")"
[ -n "${FOR_S2:-}" ] && [ -f "$FOR_S2" ] || {
  echo "could not find for_s2.jsonl ($S1/out/*/pool/export/) - set it with FOR_S2" >&2
  exit 2
}
MAX="${MAX:-4}"
FLAKE_MAX="${FLAKE_MAX:-2}"
OUT="${OUT:?OUT is missing - the round 3_test has to be given}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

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
  python3 "$S3/bin/s3_best.py" "$OUT/attempts/$cid" "$GEN" "$R" "$cid"
}

queue() {
  restore_best || true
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
    if r.get("gate") in ("error", "restamped", "build_rejected", "regen_correction"):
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
  echo "!! $cid has already used $PRIOR/$MAX cumulative tries **on the same input** - cap reached"
  queue "cap_reached" "it did not pass within $PRIOR cumulative tries under the same provenance stamp (an older attempt under a different stamp is not counted)"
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

HLANG=$(python3 "$S2/bin/harness_language.py" "$FOR_S2" "$cid" 2>/dev/null)
HLANG_RC=$?
if [ "$HLANG_RC" -eq 3 ]; then
  echo "(x) $cid needs a request the harness language cannot express"
  echo "    $HLANG"
  record 0 "harness_language_missing" "$HLANG"
  queue "harness_language_missing" "$HLANG"
  exit 1
elif [ "$HLANG_RC" -ne 0 ]; then
  record 0 "error" "harness language precheck failed"
  exit 1
fi

judge_attempt() {
  local n="$1" p="$OUT/judge/prompts/$cid.$1.md"
  local b="$OUT/judge/bundles/$cid.$1.json" od="$OUT/judge/calls/$cid/$1"
  local ans="$od/$cid.json" dec="$OUT/judge/decisions/$cid.$1.json"
  mkdir -p "$(dirname "$p")" "$(dirname "$b")" "$od/in" "$(dirname "$dec")"
  python3 "$S3/bin/s3_judge.py" prepare "$cid" --for-s2 "$FOR_S2" \
    --gen "$GEN" --out "$OUT" --source "$ROOT/0_Pipeline_Preparation/work/src/linux-7.4-rc4" \
    --bundle "$b" --prompt "$p" --call-work "$od/.agent" || return 1
  cp "$p" "$od/in/$cid.md"
  local first_ok=1
  ( cd "$S2" && AGENTS_MD="$S3/agents/judge/AGENTS.md" \
      SCHEMA="$S3/schemas/judge.json" STAGE=s3_judge EFFORT=xhigh PAR=1 PREFLIGHT=0 \
      bash bin/run_gen.sh "$od/in" "$od" ) || first_ok=0
  if [ "$first_ok" != 1 ] || [ ! -s "$ans" ] || \
     ! python3 "$S3/bin/s3_judge.py" validate "$cid" --for-s2 "$FOR_S2" \
       --gen "$GEN" --out "$OUT" --source "$ROOT/0_Pipeline_Preparation/work/src/linux-7.4-rc4" \
       --bundle "$b" --answer "$ans" --result "$dec"; then
    if [ ! -s "$dec" ]; then
      python3 - "$dec" <<'PYDEC'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]); p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(json.dumps({"valid": False, "effective_action": "invalid",
                         "errors": ["the judge call returned no schema-valid output"]},
                        ensure_ascii=False, indent=1) + "\n")
PYDEC
    fi
    record "$n" "judge_invalid" "the first S3 judge output failed machine validation; retrying it once"
    local rd="$od/reask" rp="$od/reask.md" ans2="$od/reask/$cid.json"
    mkdir -p "$rd/in"
    python3 "$S3/bin/s3_judge.py" reask --original-prompt "$p" --answer "$ans" \
      --check "$dec" --prompt "$rp" --bundle "$b" --call-work "$rd/.agent" || return 1
    cp "$rp" "$rd/in/$cid.md"
    local second_ok=1
    ( cd "$S2" && AGENTS_MD="$S3/agents/judge/AGENTS.md" \
        SCHEMA="$S3/schemas/judge.json" STAGE=s3_judge EFFORT=xhigh PAR=1 PREFLIGHT=0 \
        bash bin/run_gen.sh "$rd/in" "$rd" ) || second_ok=0
    if [ "$second_ok" = 1 ] && [ -s "$ans2" ] && python3 "$S3/bin/s3_judge.py" validate "$cid" \
        --for-s2 "$FOR_S2" --gen "$GEN" --out "$OUT" \
        --source "$ROOT/0_Pipeline_Preparation/work/src/linux-7.4-rc4" \
        --bundle "$b" --answer "$ans2" --result "$dec"; then
      ans="$ans2"
    else
      record "$n" "judge_invalid" "the second S3 judge output was invalid; using machine feedback for a general S2 retry"
      python3 "$S3/bin/s3_judge.py" fallback "$cid" --for-s2 "$FOR_S2" \
        --gen "$GEN" --out "$OUT" --source "$ROOT/0_Pipeline_Preparation/work/src/linux-7.4-rc4" \
        --bundle "$b" --result "$dec" || return 1
    fi
  fi
  JUDGE_DECISION="$dec"
  JUDGE_ACTION=$(python3 -c "import json;print(json.load(open('$dec'))['effective_action'])")
  if [ "$JUDGE_ACTION" = discard ]; then
    local audit="$OUT/judge/discards/$cid.$n"
    mkdir -p "$audit"; cp "$b" "$audit/bundle.json"; cp "$ans" "$audit/answer.json"; cp "$dec" "$audit/check.json"
  fi
}

regen() {
  local n="$1" rtag="$2" decision="${3:-}" corr="${4:-0}" correction="${5:-}" P d EF
  EF="${EFFORT:-xhigh}"
  if [ "$n" -ge "$MAX" ]; then
    EF=xhigh
    echo " ^ the last feedback - raising the effort to xhigh"
  fi
  echo "  the feedback prompt"
  if [ -n "$decision" ] && python3 - "$decision" <<'PY' >/dev/null
import json, sys
d=json.load(open(sys.argv[1]))
raise SystemExit(0 if ((d.get("answer") or {}).get("expected_order") or {}).get("change") else 1)
PY
  then
    mkdir -p "$GEN/out/judge"
    cp "$decision" "$GEN/out/judge/$cid.json"
  fi
  P="$OUT/retry_prompts/$cid.$n${corr:+.correction$corr}.md"
  _judge=(); [ -z "$decision" ] || _judge=(--judge "$decision")
  if ! GEN="$GEN" OUT="$OUT" python3 "$S3/bin/retry_prompt.py" "$cid" --attempt "$n" --out "$P" "${_judge[@]}" 2>&1 \
       | sed 's/^/    /'; then
    record "$n" "error" "the feedback prompt failed"
    queue "retry_prompt_failed" "retry_prompt.py failed"; exit 1
  fi
  if [ -n "$correction" ]; then
    {
      echo
      echo "## Machine rejection of the previous regeneration"
      echo "This correction does not spend a measurement attempt. Fix the named field or static rejection:"
      cat "$correction"
    } >> "$P"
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
  if [ -n "$decision" ]; then
    local cc="$OUT/judge/controller/$cid.$n.$corr.json" crc=0
    mkdir -p "$(dirname "$cc")"
    python3 "$S3/bin/s3_judge.py" controller-check \
      --bundle "$OUT/judge/bundles/$cid.$n.json" --decision "$decision" \
      --harness "$GEN/harness/$cid.json" --build "$GEN/out/build/$cid.json" \
      --result "$cc" || crc=$?
    if [ "$crc" -eq 11 ]; then
      why=$(python3 -c "import json;print(json.load(open('$cc')).get('reason') or '')")
      record "$n" "harness_language_missing" "$why"
      queue "harness_language_missing" "$why"
      exit 1
    fi
    if [ "$crc" -eq 10 ]; then
      why=$(python3 -c "import json;print(json.load(open('$cc')).get('reason') or '')")
      record "$n" "regen_correction" "$why"
      if [ "$corr" -lt 2 ]; then
        echo "  (retry without spending a measurement try) $why ($((corr + 1))/2)"
        regen "$n" "$rtag" "$decision" "$((corr + 1))" "$cc"
        return $?
      fi
      queue "regen_correction_cap" "$why (two controller corrections were used)"
      exit 1
    fi
  fi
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
      if [ "$st" -eq 75 ]; then
        rm -f "$R" "$OUT/run/$cid.json"
        if [ -n "${PREVR:-}" ] && [ -f "$PREVR" ]; then
          cp -f "$PREVR" "$R"
        fi
        echo "!! S3 stopped because the lab preflight failed. This did not spend a candidate try, write feedback, or discard the candidate." >&2
        echo "   Fix the lab and run the same round command again to resume." >&2
        exit 75
      fi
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
        if [ ! -f "$GEN/harness/$cid.json" ]; then
          B="$GEN/out/build/$cid.json"
          why="the provenance rebuild removed the harness"
          [ ! -f "$B" ] || why=$(python3 -c \
            "import json,sys; print(json.load(open(sys.argv[1])).get('why') or '$why')" "$B")
          record "$n" "build_rejected" "$why"
          queue "build_rejected" "$why"
          exit 1
        fi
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
        if restore_best; then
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
        cp "$OUT/gcov/$cid.tar.gz" "$F/gcov.tar.gz" 2>/dev/null || true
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
                   "$OUT/gcov/$cid.tar.gz:gcov.tar.gz" \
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
    record "$n" "build_rejected" "$why"
    echo "  (x) the build refused S2 attempt $n/$MAX statically"
    echo "     $why"
    if [ "$n" -ge "$MAX" ]; then
      echo "  !! it used all $MAX S2/S3 attempts without a runnable harness"
      queue "cap_reached" "$why"
      exit 1
    fi
    regen "$n" build || exit 1
    n=$((n + 1))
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
  if [ "$gate" = "regenerate" ]; then
    JUDGE_DECISION=""; JUDGE_ACTION=""
    if ! judge_attempt "$n"; then
      record "$n" "error" "s3_judge failed"
      queue "s3_judge_failed" "the S3 judge call or its machine validation failed"
      exit 1
    fi
    if [ "$JUDGE_ACTION" = discard ]; then
      record "$n" "discard" "the S3 judge cited a valid refutation"
      queue "discard" "the S3 judge discarded it with machine-checked evidence; see judge/discards/$cid.$n"
      exit 1
    fi
  fi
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
        queue "cap_reached" "$why"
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
      record "$n" "regenerate_once" "$why"
      exit 0
    fi
    echo "  !! all $MAX cumulative tries were used - **cap reached** (it is not a discard)"
    queue "cap_reached" "$why"
    exit 1
  fi
  regen "$n" measure "${JUDGE_DECISION:-}" || exit 1
  n=$((n + 1))
done
