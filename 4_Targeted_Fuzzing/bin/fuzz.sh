#!/usr/bin/env bash
set -uo pipefail
S4="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
GEN="${GEN:?GEN is missing - the round 2_gen has to be given (for example runs/<round>/2_gen)}"
S3="${S3:-$ROOT/3_LLM_Product_Testing}"
TEST="${TEST:?TEST is missing - the round 3_test has to be given}"
LAB_JSON="${LAB_JSON:-$PREP/lab.json}"
KEY="$PREP/work/vm/lab_key"
OUT="${OUT:?OUT is missing - the round 4_fuzz has to be given}"
LIMIT="${LIMIT:-30}"
CANDIDATE_LIMIT_S="${CANDIDATE_LIMIT_S:-900}"
CONFIRM_LIMIT_S="${CONFIRM_LIMIT_S:-900}"
CANDIDATE_START=$SECONDS
TIME_BUDGET="${TIME_BUDGET:-$CANDIDATE_LIMIT_S}"
KCSAN_REPEAT_MAX="${KCSAN_REPEAT_MAX:-30}"
KCSAN_REPEAT_SECONDS="${KCSAN_REPEAT_SECONDS:-300}"
TAIL_WAIT="${TAIL_WAIT:-65}"
RNG_SEED="${RNG_SEED:-0}"
CONFIRM=0
CONFIRM_N="${CONFIRM_N:-1}"
CONFIRM_ONLY="${CONFIRM_ONLY:-}"
CONFIRM_I="${CONFIRM_I:-1}"
if [ -n "${AFILE_CONFIRM:-}" ]; then
  CONFIRM=1
  OUT="$OUT/confirm"
  LIMIT=$((CONFIRM_N * 3))
  NOTRAFFIC_N="${NOTRAFFIC_N:-$CONFIRM_N}"
  TRIALS=1
  TIME_BUDGET="$CANDIDATE_LIMIT_S"
fi
ROUND_DIR="${ROUND_DIR:?ROUND_DIR is missing - pass the run directory explicitly}"
ROUND_DIR="$(cd "$ROUND_DIR" && pwd)"
[ -f "$ROUND_DIR/round.json" ] || {
  echo "$ROUND_DIR is not a round directory (round.json is missing)" >&2
  exit 2
}
export ROUND_DIR
export LAB_JSON S2

cid="${1:?the candidate id}"
KERNEL="${2:-}"

H0="$GEN/harness/$cid.json"
SD0="$GEN/seeds/$cid/0001.json"
HARNESS_SOURCE=current
if [ -f "$GEN/harness/pinned/$cid.json" ] && [ "${PINNED_OFF:-0}" != 1 ]; then
  H0="$GEN/harness/pinned/$cid.json"
  [ -f "$GEN/harness/pinned/seeds/$cid/0001.json" ] \
    && SD0="$GEN/harness/pinned/seeds/$cid/0001.json"
  HARNESS_SOURCE=pinned
  if [ -f "$GEN/harness/pinned/$cid.spec.json" ]; then
    PIN_SEED=$(python3 -c "
import json,sys
print((json.load(open(sys.argv[1])) or {}).get('rng_seed') or '')" \
      "$GEN/harness/pinned/$cid.spec.json" 2>/dev/null || echo "")
    [ -n "${PIN_SEED:-}" ] && RNG_SEED="$PIN_SEED"
  fi
  echo " **measuring again with the specification that produced the report** - harness/pinned/$cid.json"
  echo "     the execution random seed $RNG_SEED · to measure with the regenerated answer, PINNED_OFF=1"
fi
RJ="$TEST/reach/$cid.json"
[ -f "$H0" ]  || { echo "no harness: $H0" >&2; exit 2; }
[ -f "$SD0" ] || { echo "no seed: $SD0" >&2; exit 2; }
[ -f "$RJ" ]  || { echo "no S3 result: $RJ - S4 takes only what S3 passed" >&2; exit 2; }

read -r GATE NEED < <(python3 - "$RJ" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(d.get("gate"), ",".join(d.get("oracle_kernel_needed") or []) or "-")
PY
)
if [ "$GATE" != pass ] && [ "$GATE" != order_unconfirmed ] && [ "$CONFIRM" = 1 ]; then
  echo " - a confirming run does not look at the S3 gate (gate=$GATE): it sends the"
  echo "     reproduction material that produced the reported again on the present image. The harness stamp is written into the result"
elif [ "$GATE" != pass ] && [ "$GATE" != order_unconfirmed ]; then
  echo "the S3 gate=$GATE - S4 accepts only gate=pass or order_unconfirmed" >&2
  exit 2
fi
[ "$NEED" != "-" ] || { echo "there is no sanitizer oracle - S4 has nothing to look at (README)" >&2; exit 2; }
if [ -z "$KERNEL" ]; then KERNEL="${NEED%%,*}"; fi
case ",$NEED," in *",$KERNEL,"*) : ;; *)
  echo "the kernel $KERNEL is not needed by this candidate (it needs: $NEED)" >&2; exit 2;; esac

eval "$(python3 - "$LAB_JSON" "$KERNEL" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
k = d["kernels"].get(sys.argv[2])
if k is None:
    raise SystemExit(1)
print(f'HAS_GCOV={"1" if k.get("gcov") else "0"}')
import json as _j
import shlex as _shlex
print("KCMDLINE=" + _shlex.quote(" ".join(k.get("cmdline_extra") or [])))
print(f'KTRIALS={int(k.get("trials") or 1)}')
PY
)" || { echo "cannot read the kernel $KERNEL from lab.json" >&2; exit 2; }

LAB_KERNEL="$KERNEL" LAB_KEY="$KEY" . "$PREP/probes/labssh.sh"
SRV_PORT="$LAB_SRV_SSH"; CLI_PORT="$LAB_CLI_SSH"

KTUNE_F="$(mktemp "${TMPDIR:-/tmp}/ktune.XXXXXX")"
trap 'rm -f "$KTUNE_F"' EXIT
python3 - "$LAB_JSON" "$KERNEL" "$KTUNE_F" <<'PY' || { echo "could not read the knobs" >&2; exit 2; }
import json, sys
k = (json.load(open(sys.argv[1]))["kernels"].get(sys.argv[2]) or {})
t = k.get("runtime_tuning") or {}
with open(sys.argv[3], "w", encoding="utf-8") as f:
    for name, val in t.items():
        if name.startswith("_"):
            continue
        f.write(f"{name}={val}\n")
PY
KTUNE="$(tr '\n' ' ' < "$KTUNE_F" | sed 's/ *$//')"

TRIALS=1
GUEST_LAB="${GUEST_LAB:-$LAB_GUEST_LAB}"
srv() { srv_in "$@"; }
cli() { cli_in "$@"; }

labcheck_ok() {
  local ev="$S4/evidence/$1.${LAB_WORKER_TAG:-$KERNEL}.labcheck.json" src="$S4/bin/$1.sh"
  LABCHECK_WHY=""
  if [ ! -f "$ev" ]; then
    LABCHECK_WHY="no lab check - $ev is missing (run bin/labcheck.sh $KERNEL $1 once in this lab)"
    return 1
  fi
  LABCHECK_WHY=$(EV="$ev" SRC="$src" UNAME_NOW="$(srv 'uname -r' </dev/null 2>/dev/null | tr -d '\r')" \
    python3 -c "
import hashlib, json, os, pathlib
ev = json.loads(pathlib.Path(os.environ['EV']).read_text())
src = pathlib.Path(os.environ['SRC'])
now = 'sha256:' + hashlib.sha256(src.read_bytes()).hexdigest()[:16]
un = os.environ.get('UNAME_NOW') or ''
if ev.get('verdict') != 'ok':
    print(f\"the lab check is recorded as failed ({ev.get('why')})\")
elif ev.get('executor_sha256') != now:
    print('the runner changed after the lab check - it has to be checked again '
          f\"({ev.get('executor_sha256')} → {now})\")
elif un and ev.get('lab_uname') and ev['lab_uname'] != un:
    print(f\"this record was checked on another lab kernel ({ev['lab_uname']} -> {un})\")
else:
    print('')
" 2>/dev/null)
  [ -z "$LABCHECK_WHY" ]
}

mark_zone() {
  srv "echo 'LAB_HARNESS_START $1 $cid.$KERNEL' | sudo tee /dev/kmsg" \
    </dev/null >/dev/null 2>&1 || true
}

LAB_FROZEN="$PREP/work/vm/srv-${LAB_WORKER_TAG:-$KERNEL}.frozen.qcow2"
if [ -f "$LAB_FROZEN" ] && [ "${LAB_RECYCLE:-1}" = 1 ]; then
  echo " a disk thrown away per pair - brought up again as a new overlay over the frozen image"
  _rcok=1
  bash "$PREP/vm/run-lab.sh" recycle "$KERNEL" 2>&1 | sed 's/^/    /' \
    || _rcok=0
  printf '%s\n' "$cid.$KERNEL" > "$PREP/work/vm/pair-${LAB_WORKER_TAG:-$KERNEL}.id"
  printf '0\n' > "$PREP/work/vm/pair-${LAB_WORKER_TAG:-$KERNEL}.keep"
  if [ "$_rcok" = 1 ]; then
    REBOOT_BEFORE=0
  else
    echo " !! recycle failed - the disk could not be thrown away. At least it reboots"
    RECYCLE_FAILED=1
  fi
fi
if [ -x "$PREP/vm/fixture.sh" ] || [ -f "$PREP/vm/fixture.sh" ]; then
  LAB_JSON="$LAB_JSON" PREP="$PREP" bash "$PREP/vm/fixture.sh" "$KERNEL" --check \
    || { echo "  !! the facility check caught something - it is not shaken (see the reason above)" >&2; exit 3; }
else
  echo "  warning: $PREP/vm/fixture.sh is missing - skipping the facility check" >&2
fi

MUT="$OUT/mut/$cid.$KERNEL"
RES="$OUT/fuzz/$cid.$KERNEL.json"
LOG="$OUT/fuzz/$cid.$KERNEL.jsonl"
DM="$OUT/fuzz/dmesg/$cid.$KERNEL.txt"
BASE="$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.txt"
mkdir -p "$OUT/fuzz/dmesg" "$MUT"
RUNTAG="$(date -u +%Y%m%dT%H%M%SZ)"
printf '{"_run":"%s","cid":"%s","kernel":"%s","mode":"exact-seed","execution_limit":%s}\n' \
  "$RUNTAG" "$cid" "$KERNEL" "$LIMIT" >> "$LOG"

PREVD="$OUT/fuzz/dmesg/prev/$RUNTAG"
_nprev=0
[ "${KEEP_PREV:-0}" = 1 ] && _nprev=-1
for _f in "$OUT/fuzz/dmesg/$cid.$KERNEL."*.class.json \
          "$OUT/fuzz/dmesg/$cid.$KERNEL."*.obs.json; do
  [ -e "$_f" ] || continue
  [ "$_nprev" = -1 ] && continue
  mkdir -p "$PREVD"
  mv -f "$_f" "$PREVD/" && _nprev=$((_nprev + 1))
done
[ "$_nprev" -le 0 ] \
  || echo "  moved the ${_nprev} classifications of the previous run into dmesg/prev/$RUNTAG/ (so they do not mix)"
[ "$_nprev" = -1 ] && echo " keeping the classifications of the previous phase piled up (KEEP_PREV=1)"
printf '\n########## run %s ##########\n' "$RUNTAG" >> "$DM"

echo "-- $cid × $KERNEL  (srv $SRV_PORT / cli $CLI_PORT)  execution limit $LIMIT"
[ "$HAS_GCOV" = 0 ] || echo "  warning: this kernel has gcov - S4 does not use coverage"

if [ "$CONFIRM" = 1 ]; then
  [ -f "$AFILE_CONFIRM/harness.json" ] && [ -f "$AFILE_CONFIRM/seed.json" ] || {
    echo "  !! the execution material to confirm is not in $AFILE_CONFIRM - it cannot be confirmed" >&2; exit 2; }
  CONTROL_KIND=base_seed
  if python3 "$S2/bin/assert_oracle.py" --control-seed \
       "$AFILE_CONFIRM/harness.json" "$AFILE_CONFIRM/seed.json" \
       "$MUT/control.seed.json" >/dev/null 2>&1; then
    CONTROL_KIND=declared
  fi
  export CONTROL_KIND
  echo " the confirming run - the reproduction ${CONFIRM_N} times · the control (${CONTROL_KIND}) ${CONFIRM_N} times"
  [ "$CONTROL_KIND" = declared ] \
    && echo "    the unmodified harness is run ${CONFIRM_N} times separately too (harness_alone - it is not a reason to demote)"
  _ci=0
  while [ "$_ci" -lt "$CONFIRM_N" ]; do
    _ci=$((_ci + 1))
    if [ -n "$CONFIRM_ONLY" ]; then
      [ "$_ci" = "$CONFIRM_I" ] || continue
      case "$CONFIRM_ONLY" in
        trigger) MUT_PICK="$_ci" ;;
        control) MUT_PICK="$((100 + _ci))" ;;
        alone)   MUT_PICK="$((200 + _ci))" ;;
        *)       MUT_PICK="-" ;;
      esac
    fi
    mkdir -p "$MUT/$_ci" "$MUT/$((100 + _ci))"
    cp "$AFILE_CONFIRM/harness.json" "$MUT/$_ci/harness.json"
    cp "$AFILE_CONFIRM/seed.json"    "$MUT/$_ci/seed.json"
    printf '{"what":["the reproduction - the exact seed execution that produced the report"]}\n' > "$MUT/$_ci/what.json"
    if [ "$CONTROL_KIND" = declared ]; then
      cp "$AFILE_CONFIRM/harness.json" "$MUT/$((100 + _ci))/harness.json"
      cp "$MUT/control.seed.json"      "$MUT/$((100 + _ci))/seed.json"
      printf '{"what":[" the control - the control the specification declared (only the trigger value at a normal one)"]}\n' \
        > "$MUT/$((100 + _ci))/what.json"
      if python3 "$S2/bin/assert_oracle.py" --control-harness \
           "$AFILE_CONFIRM/harness.json" \
           "$MUT/$((100 + _ci))/harness.json.ctl" >/dev/null 2>&1; then
        mv "$MUT/$((100 + _ci))/harness.json.ctl" \
           "$MUT/$((100 + _ci))/harness.json"
        printf '{"what":[" the control - the repeat count put back to a normal value"]}\n' \
          > "$MUT/$((100 + _ci))/what.json"
      else
        rm -f "$MUT/$((100 + _ci))/harness.json.ctl"
      fi
      mkdir -p "$MUT/$((200 + _ci))"
      cp "$H0"  "$MUT/$((200 + _ci))/harness.json"
      cp "$SD0" "$MUT/$((200 + _ci))/seed.json"
      printf '{"what":["harness_alone - the unmodified S2 harness"]}\n' \
        > "$MUT/$((200 + _ci))/what.json"
    else
      cp "$H0"  "$MUT/$((100 + _ci))/harness.json"
      cp "$SD0" "$MUT/$((100 + _ci))/seed.json"
      printf '{"what":["the control - the S2 base seed (there is no declared control)"]}\n' \
        > "$MUT/$((100 + _ci))/what.json"
    fi
  done
else
  REPEAT_MAX=1
  if [ "$KERNEL" = kcsan ]; then
    REPEAT_MAX="$KCSAN_REPEAT_MAX"
    [ "$TIME_BUDGET" -le "$KCSAN_REPEAT_SECONDS" ] || TIME_BUDGET="$KCSAN_REPEAT_SECONDS"
  fi
  echo "  preparing the exact S2 seed ($REPEAT_MAX execution(s))"
  for _i in $(seq 1 "$REPEAT_MAX"); do
    mkdir -p "$MUT/$_i"
    cp "$H0" "$MUT/$_i/harness.json"
    cp "$SD0" "$MUT/$_i/seed.json"
    printf '{"what":["the exact S2 seed, execution %s"]}\n' "$_i" > "$MUT/$_i/what.json"
  done
fi

echo "  uploading the code, tables and lab to the guest"
cli "mkdir -p $GUEST_LAB/2/bin $GUEST_LAB/2/xdr $GUEST_LAB/2/out/xdr \
     $GUEST_LAB/2/harness $GUEST_LAB/2/seeds/$cid $GUEST_LAB/3/bin" </dev/null || exit 1
for f in bin/rpclib.py bin/xdr.py bin/seed.py bin/concurrency.py bin/lab.py xdr/field_roles.json; do
  cli "cat > $GUEST_LAB/2/$f" < "$S2/$f" || exit 1
done
for f in "$S2"/out/xdr/*.json; do
  cli "cat > $GUEST_LAB/2/out/xdr/$(basename "$f")" < "$f" || exit 1
done
cli "cat > $GUEST_LAB/lab.json" < "$LAB_JSON" || exit 1
cli "cat > $GUEST_LAB/3/bin/run_harness.py" < "$S3/bin/run_harness.py" || exit 1

put_ok() {
  local want have
  want=$(wc -c < "$2")
  have=$(cli "wc -c < $1" </dev/null 2>/dev/null | tr -d ' \r')
  [ "$want" = "$have" ] || { echo "the upload failed: $1 - sent $want bytes, the guest has ${have:-?} bytes" >&2; return 1; }
}
for f in bin/rpclib.py bin/xdr.py bin/seed.py bin/concurrency.py bin/lab.py xdr/field_roles.json; do
  put_ok "$GUEST_LAB/2/$f" "$S2/$f" || exit 1
done
for f in "$S2"/out/xdr/*.json; do
  put_ok "$GUEST_LAB/2/out/xdr/$(basename "$f")" "$f" || exit 1
done
put_ok "$GUEST_LAB/lab.json" "$LAB_JSON" || exit 1
put_ok "$GUEST_LAB/3/bin/run_harness.py" "$S3/bin/run_harness.py" || exit 1

if [ "${REBOOT_BEFORE:-1}" = 1 ]; then
  echo "  rebooting - clearing the state between candidates"
  B0=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
  srv 'sudo systemctl reboot' </dev/null >/dev/null 2>&1 || true
  sleep 10
  B1=""
  for _i in $(seq 1 40); do
    B1=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
    [ -n "$B1" ] && [ "$B1" != "$B0" ] && break
    B1=""
    sleep 4
  done
  [ -n "$B1" ] || { echo "  !! the server did not come back after the reboot - it is not shaken" >&2
                    exit 1; }
  echo "    it came back (the boot_id changed). Waiting until grace ends"
  sleep "${GRACE_WAIT:-95}"
fi

TUNED=""
TUNE_FAIL=""
if [ -s "$KTUNE_F" ]; then
  echo "  sanitizer tuning - $KTUNE"
  while IFS='=' read -r kn kv; do
    [ -n "$kn" ] || continue
    if ! srv "sudo bash -c 'f=/sys/module/$KERNEL/parameters/$kn; [ -w \"\$f\" ] || exit 7; echo $kv > \"\$f\"'" \
         </dev/null >/dev/null 2>&1; then
      echo "    !! could not write $kn (it is read-only or missing)" >&2
      TUNE_FAIL="$TUNE_FAIL $kn"
    fi
  done < "$KTUNE_F"
  TUNED=$(srv "sudo bash -c 'for f in /sys/module/$KERNEL/parameters/*; do printf \"%s=%s \" \"\$(basename \$f)\" \"\$(cat \$f 2>/dev/null)\"; done'" \
            </dev/null 2>/dev/null | tr -d '\r')
  echo "    after applying: $TUNED"
  while IFS='=' read -r kn kv; do
    [ -n "$kn" ] || continue
    case " $TUNED " in
      *" $kn=$kv "*) : ;;
      *) echo "    !! $kn did not go in as $kv (see the line above for the value now)" >&2
         case " $TUNE_FAIL " in *" $kn "*) : ;; *) TUNE_FAIL="$TUNE_FAIL $kn";; esac ;;
    esac
  done < "$KTUNE_F"
  [ -n "$TUNE_FAIL" ] && echo "  !! knobs whose tuning did not apply:$TUNE_FAIL - the result of this run is not the result of that setting" >&2
fi

BG="$OUT/fuzz/dmesg/$cid.$KERNEL.background.txt"
PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" --scan-background "$OUT" \
  /dev/null > "$BG" 2>/dev/null || : > "$BG"
[ -s "$BG" ] && echo "  $(wc -l < "$BG") background head lines - those reports are not counted as a target"

HAS_ASSERT=0
python3 "$S2/bin/assert_oracle.py" --has "$H0" >/dev/null 2>&1 && HAS_ASSERT=1
HAS_PROBE=0; HAS_LEAK=0
python3 "$S2/bin/probe_oracle.py" --has "$H0" >/dev/null 2>&1 && HAS_PROBE=1
python3 "$S2/bin/probe_oracle.py" --has-leak "$H0" >/dev/null 2>&1 && HAS_LEAK=1
OBSDIR="$OUT/fuzz/dmesg"
if [ "$HAS_PROBE" = 1 ]; then
  PCHK=$(KERNEL="$KERNEL" python3 "$S2/bin/probe_oracle.py" --check "$H0" \
           --kernel "$KERNEL" 2>&1) || {
    printf '%s\n' "$PCHK" | sed 's/^/    /'
    echo "  !! a machine cannot judge the state observation specification - it is not shaken" >&2; exit 3; }
  echo "  the state observation oracle - attached and detached through tracefs for each execution"
fi
[ "$HAS_LEAK" = 1 ] && echo "  the leak oracle - kmemleak clear -> scan x2 for each execution"
LEAK_UNVERIFIED=""
if [ "$HAS_LEAK" = 1 ] && ! labcheck_ok leak_kmemleak; then
  LEAK_UNVERIFIED="$LABCHECK_WHY"
  echo " !! there is no positive control for the leak oracle - the kmemleak verdict is not counted:"
  echo "     $LABCHECK_WHY"
fi
HAS_LOG=0
python3 "$S2/bin/log_oracle.py" --has "$H0" >/dev/null 2>&1 && HAS_LOG=1
LOG_MASKS=""
if [ "$HAS_LOG" = 1 ]; then
  if ! python3 "$S2/bin/log_oracle.py" --check "$H0" >/dev/null 2>&1; then
    echo "  !! the log oracle specification was refused - it is not judged with that oracle" >&2
    python3 "$S2/bin/log_oracle.py" --check "$H0" 2>&1 | sed 's/^/     /' >&2
    HAS_LOG=0
  else
    LOG_MASKS=$(python3 "$S2/bin/log_oracle.py" --masks "$H0" 2>/dev/null)
    if [ -n "$LOG_MASKS" ]; then
      srv "sudo sysctl -q -w $LOG_MASKS" </dev/null >/dev/null 2>&1 \
        && echo "  the log oracle - the debug mask was turned on: $LOG_MASKS" \
        || { echo "  !! could not turn the mask on ($LOG_MASKS)" >&2; HAS_LOG=0; }
    fi
  fi
fi
AFILE="$OUT/fuzz/dmesg/$cid.$KERNEL.assert.jsonl"
if [ "${KEEP_PREV:-0}" != 1 ] \
   && { [ "$HAS_ASSERT" = 1 ] || [ "$HAS_PROBE" = 1 ] || [ "$HAS_LEAK" = 1 ]; }; then
  : > "$AFILE"
fi
if [ "$HAS_ASSERT" = 1 ]; then
  echo "  the response assertion oracle - a machine computes the expression for each execution (the history stays in $LOG)"
  ACHK=$(python3 "$S2/bin/assert_oracle.py" --check "$H0" 2>&1) || {
    printf '%s\n' "$ACHK" | sed 's/^/    /'
    echo "  !! a machine cannot judge the response assertion specification - it is not shaken" >&2; exit 3; }
fi

. "$PREP/probes/fxreset.sh"
echo "  the baseline dmesg (kept in full - a hash alone does not allow a comparison afterwards)"
srv 'sudo dmesg --read-clear' </dev/null > "$BASE" \
  || { echo "could not read the baseline" >&2; exit 1; }
echo "    $(wc -l < "$BASE") lines"
BCLS=$(PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" "$BASE" \
         --cand "$cid" --harness "$H0" --kernel "$KERNEL" --as-background \
         --background "$BG" --json 2>/dev/null)
if [ -n "$BCLS" ]; then
  printf '%s' "$BCLS" > "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json"
  BPOL=$(python3 - "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json" <<'PY'
import json, pathlib, sys
KEYS = ("target_reports", "in_scope_reports", "reports",
        "background_reports", "out_of_scope_reports")
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text()) or {}
except Exception:
    print(0)
else:
    n = 0
    for k in KEYS:
        for r in (d.get(k) or []):
            if r.get("target_hit") or r.get("scope_hit"):
                n += 1
    c = d.get("counts") or {}
    print(n or int(c.get("target") or 0) + int(c.get("in_scope") or 0))
PY
)
  if [ "${BPOL:-0}" -gt 0 ] 2>/dev/null; then
    echo "  !! the baseline is polluted - the baseline had ${BPOL} in-scope defect reports"
    echo "     the facility produced them (the harness has not sent anything yet). The baseline"
    echo " is taken again - but this pair still keeps 'baseline_polluted'"
    fx_reset
    if [ "${CLD_RESET:-1}" = 1 ]; then
      _cldn=$(cld_reset 2>/dev/null)
      echo " cleared the client records (${_cldn:-?} entries in nfsdcld, sm and sm.bak)"
      cp -f "$BASE" "$BASE.polluted" 2>/dev/null || true
      B0=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
      srv 'sudo systemctl reboot' </dev/null >/dev/null 2>&1 || true
      sleep 10
      B1=""
      for _i in $(seq 1 40); do
        B1=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
        [ -n "$B1" ] && [ "$B1" != "$B0" ] && break
        B1=""
        sleep 4
      done
      if [ -n "$B1" ]; then
        echo "     it booted again (the boot_id changed) - waiting for grace"
        sleep "${GRACE_WAIT:-95}"
        fx_reset
        srv 'sudo dmesg --read-clear' </dev/null > "$BASE" 2>/dev/null || true
        BCLS=$(PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" "$BASE" \
                 --cand "$cid" --harness "$H0" --kernel "$KERNEL" --as-background \
                 --background "$BG" --json 2>/dev/null)
        [ -n "$BCLS" ] && printf '%s' "$BCLS" \
          > "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json"
        CLD_WIPED=1
        echo "     took the baseline again in a new window ($(wc -l < "$BASE") lines)"
      else
        echo "     !! the server that booted again did not come back - using the old baseline" >&2
      fi
    fi
    srv 'sudo dmesg --read-clear' </dev/null > "$BASE.2" 2>/dev/null || true
    if [ "${CLD_WIPED:-0}" != 1 ] && { [ -s "$BASE.2" ] || [ -f "$BASE.2" ]; }; then
      cat "$BASE.2" >> "$BASE"
      BCLS2=$(PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" "$BASE" \
                --cand "$cid" --harness "$H0" --kernel "$KERNEL" --as-background \
                --background "$BG" --json 2>/dev/null)
      [ -n "$BCLS2" ] && printf '%s' "$BCLS2" \
        > "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json"
      echo "     took the baseline again ($(wc -l < "$BASE.2") lines more)"
    fi
    BASELINE_POLLUTED="$BPOL"
  fi
  if [ -n "${CONFIRM_ONLY:-}" ]; then
    _bcj="$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json"
    [ -f "$_bcj" ] && cp -f "$_bcj" \
      "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.$CONFIRM_ONLY$CONFIRM_I.class.json" \
      2>/dev/null || true
    [ -f "$BASE" ] && cp -f "$BASE" \
      "${BASE%.txt}.$CONFIRM_ONLY$CONFIRM_I.txt" 2>/dev/null || true
  fi
  _IMG=$(KERN="$KERNEL" python3 -c "
import importlib.util, os, sys
sp = importlib.util.spec_from_file_location('_p4', '$S4/bin/provenance.py')
m = importlib.util.module_from_spec(sp)
try:
    sp.loader.exec_module(m); print(m.fixture_reset(os.environ.get('KERN')))
except Exception:
    print('none:no-frozen-image')" 2>/dev/null | tail -1)
  python3 "$S4/bin/lab_sigs.py" add "$ROUND_DIR" "${_IMG:-none:no-frozen-image}" \
    "$cid.$KERNEL" "$OUT/fuzz/dmesg/$cid.$KERNEL.baseline.class.json" \
    2>&1 | sed 's/^/  /' || true
  python3 - "$BCLS" <<'PY'
import json, sys
c = (json.loads(sys.argv[1]) or {}).get("counts") or {}
n = sum(c.values())
if n:
    print(f"    !! the baseline already has {n} reports {dict(c)} - this candidate did not produce them")
PY
fi

BCLS_EMPTY=0
[ -n "${BCLS:-}" ] || BCLS_EMPTY=1

BOOT0=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
alive() {
  local b l
  b=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
  [ -n "$b" ] || { echo "the server does not answer (ssh failed)"; return 1; }
  [ "$b" = "$BOOT0" ] || { echo "it rebooted (the boot_id changed) - treating it as a crash"; return 1; }
  l=$(srv 'pgrep -c lockd || true' </dev/null 2>/dev/null | tr -d ' \r')
  [ "${l:-0}" -ge 1 ] || { echo "there is no lockd thread - it died"; return 1; }
  return 0
}
alive || { echo "  !! the server was not healthy from the start - it is not shaken" >&2
           SRV_DEAD=1; }
SRV_DEAD="${SRV_DEAD:-0}"

RPC_PROGS="${RPC_PROGS:-100000:2 100003:3 100005:3 100021:4}"
rpc_alive() {
  local out bad
  out=$(srv "for pv in $RPC_PROGS; do
      if sudo rpcinfo -T tcp 127.0.0.1 \${pv%%:*} \${pv##*:} >/dev/null 2>&1
      then echo \"ok:\$pv\"; else echo \"fail:\$pv\"; fi; done" \
      </dev/null 2>/dev/null | tr -d '\r')
  [ -n "$out" ] || { echo "could not send an RPC NULL (ssh failed)"; return 1; }
  bad=$(printf '%s\n' "$out" | sed -n 's/^fail:100000:.*/portmapper/p;
        s/^fail:100003:.*/nfs/p; s/^fail:100005:.*/mountd/p;
        s/^fail:100021:.*/nlockmgr/p' | tr '\n' ' ')
  [ -z "$bad" ] || { echo "it does not answer an RPC NULL: ${bad}- the rpcbind registration is gone (it is not a crash)"; return 1; }
  return 0
}

bootid() { srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null \
             | tr -d '\r'; }
unmrow() {
  say "$(python3 -c "
import json, os, sys
r = {'stage': sys.argv[1], sys.argv[2]: sys.argv[3], 'unmeasured': True}
if os.environ.get('CONFIRM_RUN'):
    r['_confirm'] = os.environ['CONFIRM_RUN']
print(json.dumps(r, ensure_ascii=False))" "$1" "$2" "$3")"
}
say() { python3 - "$LOG" "$@" <<'PY'
import datetime, json, sys
log = sys.argv[1]
rec = json.loads(sys.argv[2])
rec["at"] = datetime.datetime.now().astimezone().isoformat()
with open(log, "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
PY
}

if [ "${BCLS_EMPTY:-0}" = 1 ] && [ -n "${CONFIRM_ONLY:-}" ]; then
  echo " !! the baseline classification is empty - this phase is not measured"
  unmrow "${CONFIRM_ONLY}${CONFIRM_I:-}" baseline_unclassified 1
fi

VERDICT=exhausted
HIT_N=-1
NRUN=0; NSKIP=0; NFAIL=0; NREP_T=0; NREP_S=0; NREP_O=0; NDROVE=0; NORACLE=0
NTRANS=0; LAB_UNSTABLE=0; TRANS_MAX="${TRANS_MAX:-10}"
INPUT_UNRESP=0; INPUT_UNRESP_FILE=""
if [ "$SRV_DEAD" = 0 ]; then
  RPCWHY=$(rpc_alive) || { echo "  !! from the start, $RPCWHY" >&2
                           LAB_UNSTABLE=1; SRV_DEAD=1; }
fi
RWHY=""; SETUP_FAIL=""
if [ "$SRV_DEAD" = 1 ]; then
  VERDICT=blocked
  echo "  !! the server was not healthy, so the seed was not sent"
fi
[ "$TRIALS" -gt 1 ] && echo "  repeats - ${TRIALS} per seed execution (KCSAN is a lottery)"
NEXEC=0
T0=$SECONDS
TIMEUP=0
BATCH=0
LIMIT_HIT=0
MUTDIR="$MUT"
HIT_DIR="$MUT"
REP_LADDER="8 32 64 128 256"
while :; do
PLAN=""
for d in $(ls -1 "$MUTDIR" 2>/dev/null | sort -n); do
  [ -z "${MUT_PICK:-}" ] || [ "$d" = "$MUT_PICK" ] || continue
  for _t in $(seq 1 "$TRIALS"); do PLAN="$PLAN $d:$_t"; done
done
for nt in $PLAN; do
  [ "$SRV_DEAD" = 1 ] && break
  if [ $((SECONDS - T0)) -gt "$TIME_BUDGET" ]; then
    TIMEUP=1
    echo "  the time budget of ${TIME_BUDGET} s was passed - no more repeats are sent"
    break
  fi
  n="${nt%%:*}"; tri="${nt##*:}"
  TAG="$n"; [ "$TRIALS" -gt 1 ] && TAG="$n.t$tri"
  W="$MUTDIR/$n/what.json"
  [ -f "$W" ] || continue
  if [ ! -f "$MUTDIR/$n/seed.json" ]; then
    [ "$tri" = 1 ] && { NSKIP=$((NSKIP+1)); say "{\"n\":$n,\"skipped\":\"static_check\"}"; }
    continue
  fi
  if [ "$tri" = 1 ] && [ "$NRUN" -ge "$LIMIT" ]; then
    LIMIT_HIT=1
    echo "  the execution limit $LIMIT was reached - no more repeats are sent (the limit was hit)"
    break
  fi
  [ "$tri" = 1 ] && NRUN=$((NRUN+1))
  NEXEC=$((NEXEC+1))
  cli "cat > $GUEST_LAB/2/harness/$cid.json"      < "$MUTDIR/$n/harness.json" || exit 1
  cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json"   < "$MUTDIR/$n/seed.json"    || exit 1
  put_ok "$GUEST_LAB/2/harness/$cid.json"    "$MUTDIR/$n/harness.json" || exit 1
  put_ok "$GUEST_LAB/2/seeds/$cid/0001.json" "$MUTDIR/$n/seed.json"    || exit 1
  cli "sudo rm -f /tmp/$cid.result.json" </dev/null || exit 1
  fx_reset
  if [ "$HAS_PROBE" = 1 ] || [ "$HAS_LEAK" = 1 ]; then
    KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" arm "$H0" \
      "$OBSDIR/$cid.$KERNEL.$TAG.trigger" 2>&1 | sed 's/^/      /' || true
  fi
  mark_zone trigger
  cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
    python3 $GUEST_LAB/3/bin/run_harness.py \
    $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
    --out /tmp/$cid.result.json" </dev/null >/dev/null 2>&1
  RUNST=$?
  RJSON=$(cli "cat /tmp/$cid.result.json" </dev/null 2>/dev/null)
  if [ -z "$RJSON" ]; then
    NFAIL=$((NFAIL+1)); RJSON='{"run":"runner_crashed"}'
    mark_zone trigger
    ERRTXT=$(cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
      python3 $GUEST_LAB/3/bin/run_harness.py \
      $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
      --out /tmp/$cid.result.json" </dev/null 2>&1 | tail -4 | tr '\n' ' ')
    printf '    %6s  %-12s %s\n' "$TAG" "run failed" "${ERRTXT:0:120}"
    say "$(python3 -c "
import json,sys; print(json.dumps({'n':int(sys.argv[1]),'trial':int(sys.argv[3]),'runner_failed':True,'stderr':sys.argv[2]}, ensure_ascii=False))" "$n" "$ERRTXT" "$tri")"
  fi
  if { [ "$GATE" = pass ] || [ "$GATE" = order_unconfirmed ]; } && [ -n "$RJSON" ]; then
    RJSON=$(printf '%s' "$RJSON" | python3 -c '
import json,sys
d=json.load(sys.stdin)
d["s3_gate"]=sys.argv[1]
d["response_mismatch"]=d.get("drove_path") is False
print(json.dumps(d, ensure_ascii=False))
' "$GATE" 2>/dev/null || printf '%s' "$RJSON")
    RJSON=$(printf '%s' "$RJSON" | python3 "$S4/bin/s4_drove.py" \
      --s3 "$TEST/run/$cid.json" 2>/dev/null || printf '%s' "$RJSON")
  fi

  NEW=$(srv 'sudo dmesg --read-clear' </dev/null 2>/dev/null)
  KIND=none
  if [ -n "$NEW" ]; then
    printf '\n===== execution %s =====\n%s\n' "$TAG" "$NEW" >> "$DM"
    CLS=$(printf '%s\n' "$NEW" | PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" - \
            --cand "$cid" --harness "$H0" --kernel "$KERNEL" --json \
            --baseline "$BASE" --background "$BG" \
            2> "$OUT/fuzz/dmesg/$cid.$KERNEL.$TAG.oracle.err")
    ORC=$?
    if [ "$ORC" -gt 1 ] || [ -z "$CLS" ]; then
      NORACLE=$((NORACLE+1))
      KIND=oracle_failed
      printf '    %6s  %-14s %s\n' "$TAG" "oracle failed" \
        "$(tail -2 "$OUT/fuzz/dmesg/$cid.$KERNEL.$TAG.oracle.err" 2>/dev/null | tr '\n' ' ' | cut -c1-110)"
    fi
    if [ -n "$CLS" ]; then
      CF="$OUT/fuzz/dmesg/$cid.$KERNEL.$TAG.class.json"
      printf '%s' "$CLS" > "$CF"
      read -r t s o < <(python3 - "$CF" <<'PY'
import json, pathlib, sys
try:
    c = (json.loads(pathlib.Path(sys.argv[1]).read_text()) or {}).get("counts") or {}
except Exception:
    print("")
else:
    print(c.get("target", 0), c.get("in_scope", 0), c.get("out_of_scope", 0))
PY
)
      if [ -z "${t:-}" ]; then
        NORACLE=$((NORACLE+1))
        KIND=oracle_failed
        printf '    %6s  %-14s %s\n' "$TAG" "cls read failed" \
          "could not read a number from $CF - the 'no report' of this execution is not a measurement"
      else
        NREP_T=$((NREP_T+t)); NREP_S=$((NREP_S+s)); NREP_O=$((NREP_O+o))
        if [ "$t" -gt 0 ]; then KIND=target
        elif [ "$s" -gt 0 ]; then KIND=in_scope
        elif [ "$o" -gt 0 ]; then KIND=out_of_scope; fi
      fi
    fi
  fi
  DROVE=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print('err'); raise SystemExit
print('yes' if d.get('s4_drove_path', d.get('drove_path')) else ('no:'+str(d.get('run'))))" 2>/dev/null)
  S3PASS=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print('0'); raise SystemExit
print('1' if d.get('s3_gate') in ('pass', 'order_unconfirmed') else '0')" 2>/dev/null)
  EVIDENCE_OK=0
  { [ "$DROVE" = yes ] || [ "$S3PASS" = 1 ]; } && EVIDENCE_OK=1
  RWHY=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: w=json.load(sys.stdin).get('why') or ''
except Exception: w=''
print(str(w).replace(chr(10),' ')[:400])" 2>/dev/null)
  DROVE_COUNTED=0
  case "$DROVE" in yes) NDROVE=$((NDROVE+1)); DROVE_COUNTED=1;; esac
  RPC_REQUIRED=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: print('1' if json.load(sys.stdin).get('s3_response_requires_rpc') else '0')
except Exception: print('0')" 2>/dev/null)
  DROVE_BASIS=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: print(','.join(json.load(sys.stdin).get('s4_drove_basis') or []))
except Exception: print('')" 2>/dev/null)
  case "$DROVE" in
    no:transport_error) NTRANS=$((NTRANS+1)) ;;
    *)                  NTRANS=0 ;;
  esac
  if [ "$NTRANS" -ge "$TRANS_MAX" ]; then
    LAB_UNSTABLE=1; VERDICT=blocked
    echo " !! transport failures ran to ${NTRANS} in a row - **the lab is tangled. Stopping**."
    echo "     the 'not reproduced' of this pair is not a refutation - bring the lab back and measure again."
    break
  fi
  if [ "$DROVE" != yes ] && [ "$SRV_DEAD" != 1 ] && [ "$HAS_PROBE" != 1 ]; then
    RPCWHY=$(rpc_alive) || {
      LAB_UNSTABLE=1; VERDICT=blocked
      say "{\"n\":$n,\"trial\":$tri,\"lab_unstable\":\"rpc_null_failed\"}"
      printf '    %6s  %-14s %s\n' "$TAG" "lab unstable" "$RPCWHY"
      echo " !! $RPCWHY - **stopping**. The 'not reproduced' of this pair is not a refutation."
      break
    }
    if [ "$RPC_REQUIRED" = 1 ]; then
      RJSON=$(printf '%s' "$RJSON" | python3 "$S4/bin/s4_drove.py" \
        --s3 "$TEST/run/$cid.json" --rpc-alive 2>/dev/null || printf '%s' "$RJSON")
      DROVE=yes; NDROVE=$((NDROVE+1)); DROVE_COUNTED=1
      DROVE_BASIS=s3_response_match
    fi
  fi
  ASSERT_HIT=0
  if [ "$HAS_LOG" = 1 ] && [ "$EVIDENCE_OK" = 1 ]; then
    printf '%s\n' "$NEW" > "$MUTDIR/$n/dmesg.txt"
    python3 "$S2/bin/log_oracle.py" --judge "$MUTDIR/$n/harness.json" \
      "$MUTDIR/$n/dmesg.txt" > "$MUTDIR/$n/log.trigger.json" 2>/dev/null
    LST=$?
    LCARG=none
    if [ "$LST" = 0 ]; then
      if python3 "$S2/bin/assert_oracle.py" --control-seed \
           "$MUTDIR/$n/harness.json" "$MUTDIR/$n/seed.json" \
           "$MUTDIR/$n/log.control.seed.json" >/dev/null 2>&1; then
        fx_reset
        mark_zone control
        cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$MUTDIR/$n/log.control.seed.json" \
          && cli "sudo rm -f /tmp/$cid.logctl.json" </dev/null \
          && cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
               python3 $GUEST_LAB/3/bin/run_harness.py \
               $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
               --out /tmp/$cid.logctl.json" </dev/null >/dev/null 2>&1
        CNEW=$(srv 'sudo dmesg --read-clear' </dev/null 2>/dev/null)
        printf '\n===== the control of execution %s (the log oracle) =====\n%s\n' "$TAG" "$CNEW" >> "$DM"
        printf '%s\n' "$CNEW" > "$MUTDIR/$n/log.control.dmesg.txt"
        python3 "$S2/bin/log_oracle.py" --judge "$MUTDIR/$n/harness.json" \
          "$MUTDIR/$n/log.control.dmesg.txt" > "$MUTDIR/$n/log.control.json" 2>/dev/null
        [ -s "$MUTDIR/$n/log.control.json" ] && LCARG="$MUTDIR/$n/log.control.json"
      fi
    fi
    LF=$(python3 "$S2/bin/log_oracle.py" --combine \
           "$MUTDIR/$n/log.trigger.json" "$LCARG" 2>/dev/null)
    LVERD=$(printf '%s' "$LF" | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('verdict') or 'unjudged')
except Exception: print('unjudged')" 2>/dev/null)
    printf '%s' "$LF" > "$MUTDIR/$n/log.combined.json"
    AFILE="$AFILE" python3 - "$n" "$tri" "${LVERD:-unjudged}" "$MUTDIR/$n" <<'PYL'
import json, os, pathlib, sys
n, tri, verd, d = (int(sys.argv[1]), int(sys.argv[2]), sys.argv[3],
                   pathlib.Path(sys.argv[4]))


def L(name):
    p = d / name
    try:
        return json.loads(p.read_text()) if p.is_file() else None
    except ValueError:
        return None


rec = {"n": n, "trial": tri, "verdict": verd, "oracle_kind": "log",
       "trigger": L("log.trigger.json"), "control": L("log.control.json"),
       "why": (L("log.combined.json") or {}).get("why")}
import datetime as _dt
rec["at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
if os.environ.get("CONFIRM_RUN"):
    rec["_confirm"] = os.environ["CONFIRM_RUN"]
with open(os.environ["AFILE"], "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
PYL
    case "${LVERD:-}" in
      reported) ASSERT_HIT=1
        printf '    %6s  %-14s %s\n' "$TAG" "log violated" \
          "that line fired under the trigger only - it is a report" ;;
      control_contradicts)
        printf '    %6s  %-14s %s\n' "$TAG" "ctl refuted" \
          "that line fired under the control too - it is not counted" ;;
    esac
  fi
  if [ "$DROVE" = "no:server_unresponsive" ] && [ "${HANG_ORACLE:-1}" != 0 ]; then
    echo "  !! the trigger stopped responding - recycling the lab and running one control"
    printf '%s' "$RJSON" > "$MUTDIR/$n/run.json"
    HANG_RECYCLE=1 KERNEL="$KERNEL" S2="$S2" GUEST_LAB="$GUEST_LAB" LAB_KEY="$KEY" \
      bash "$S4/bin/hang_probe.sh" "$cid" "$n" "$MUTDIR/$n" \
        "$MUTDIR/$n/harness.json" 2>&1 | sed 's/^/      /' || true
    if [ -s "$MUTDIR/$n/hang.json" ]; then
      HV=$(python3 -c "
import json,sys
try: print(json.load(open(sys.argv[1])).get('verdict') or 'unjudged')
except Exception: print('unjudged')" "$MUTDIR/$n/hang.json" 2>/dev/null)
      AFILE="$AFILE" python3 - "$n" "$tri" "${HV:-unjudged}" "$MUTDIR/$n" <<'PYH'
import json, os, pathlib, sys
n, tri, verd, d = (int(sys.argv[1]), int(sys.argv[2]), sys.argv[3],
                   pathlib.Path(sys.argv[4]))
try:
    t = json.loads((d / "hang.json").read_text())
except Exception:
    t = None
rec = {"n": n, "trial": tri, "verdict": verd, "oracle_kind": "hang",
       "trigger": t, "control": (t or {}).get("control"),
       "why": (t or {}).get("why")}
import datetime as _dt
rec["at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
if os.environ.get("CONFIRM_RUN"):
    rec["_confirm"] = os.environ["CONFIRM_RUN"]
with open(os.environ["AFILE"], "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
PYH
      case "${HV:-}" in
        reported) ASSERT_HIT=1
          printf '    %6s  %-14s %s\n' "$TAG" "stopped" \
            "it stopped on a correct call and the control answered - it is a report" ;;
        violated) printf '    %6s  %-14s %s\n' "$TAG" "stopped(record)" \
            "only the trigger stopped but there is no watchdog line or target stack - it is not counted" ;;
      esac
      HCTL=$(python3 -c "
import json,sys
try: print('1' if (json.load(open(sys.argv[1])).get('control') or {}).get('ran') else '0')
except Exception: print('0')" "$MUTDIR/$n/hang.json" 2>/dev/null)
      if [ "$HCTL" != 1 ]; then
        LAB_UNSTABLE=1; VERDICT=blocked
        SETUP_FAIL="server/lab state: control did not respond after recycle"
        echo "  !! the control did not answer after a clean recycle - stopping this pair as a server/lab failure"
      else
        INPUT_UNRESP=1; INPUT_UNRESP_FILE="$MUTDIR/$n/hang.json"
        [ "${HV:-}" = reported ] && { VERDICT=oracle_hit; HIT_N=$n; HIT_DIR="$MUTDIR"; } \
          || VERDICT=input_unresponsive
        echo "  !! the recycled control answered - recording an input-induced unresponsive candidate and stopping early"
      fi
      break
    fi
  fi
  if [ "$HAS_ASSERT" = 1 ] && [ "$EVIDENCE_OK" = 1 ]; then
    printf '%s' "$RJSON" > "$MUTDIR/$n/run.json"
    AJ=$(python3 "$S2/bin/assert_oracle.py" --judge "$MUTDIR/$n/harness.json" \
           "$MUTDIR/$n/run.json" 2>/dev/null); AST=$?
    printf '%s' "$AJ" > "$MUTDIR/$n/assert.trigger.json"
    CARG=none
    if [ "$AST" = 0 ]; then
      if python3 "$S2/bin/assert_oracle.py" --control-seed \
           "$MUTDIR/$n/harness.json" "$MUTDIR/$n/seed.json" \
           "$MUTDIR/$n/control.seed.json" >/dev/null 2>&1; then
        fx_reset; mark_zone control
        cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$MUTDIR/$n/control.seed.json" \
          && cli "sudo rm -f /tmp/$cid.control.json" </dev/null \
          && cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
               python3 $GUEST_LAB/3/bin/run_harness.py \
               $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
               --out /tmp/$cid.control.json" </dev/null >/dev/null 2>&1
        CRJ=$(cli "cat /tmp/$cid.control.json" </dev/null 2>/dev/null)
        if [ -n "$CRJ" ]; then
          printf '%s' "$CRJ" > "$MUTDIR/$n/control.run.json"
          python3 "$S2/bin/assert_oracle.py" --judge "$MUTDIR/$n/harness.json" \
            "$MUTDIR/$n/control.run.json" > "$MUTDIR/$n/assert.control.json" 2>/dev/null
          [ -s "$MUTDIR/$n/assert.control.json" ] && CARG="$MUTDIR/$n/assert.control.json"
        fi
      fi
    fi
    AF=$(python3 "$S2/bin/assert_oracle.py" --combine \
           "$MUTDIR/$n/assert.trigger.json" "$CARG" 2>/dev/null)
    AVERD=$(printf '%s' "$AF" | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('verdict') or 'unjudged')
except Exception: print('unjudged')" 2>/dev/null)
    AFILE="$AFILE" python3 - "$n" "$tri" "$AVERD" "$MUTDIR/$n" <<'PY'
import json, os, pathlib, sys
n, tri, verd, d = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], pathlib.Path(sys.argv[4])


def L(name):
    p = d / name
    try:
        return json.loads(p.read_text()) if p.is_file() else None
    except ValueError:
        return None


rec = {"n": n, "trial": tri, "verdict": verd, "oracle_kind": "assert",
       "trigger": L("assert.trigger.json"), "control": L("assert.control.json")}
c = (rec.get("control") or {})
rec["why"] = {"reported": "it violated under the trigger and satisfied under the control",
              "control_contradicts": "it violated under the control too - this input is not the cause",
              "satisfied": "the assertion did not break",
              "violated": "it violated but the control could not be told",
              "unjudged": "it could not be told"}.get(verd, verd)
import datetime as _dt
rec["at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
if os.environ.get("CONFIRM_RUN"):
    rec["_confirm"] = os.environ["CONFIRM_RUN"]
with open(os.environ["AFILE"], "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
PY
    case "$AVERD" in
      reported)
        ASSERT_HIT=1
        printf '    %6s  %-14s %s\n' "$TAG" "assert viol" \
          "the trigger violated + the control satisfied - it is a report"
        ;;
      control_contradicts)
        printf '    %6s  %-14s %s\n' "$TAG" "ctl refuted" \
          "it violated under the control too - it is not counted as a report"
        ;;
      unjudged)
        [ "$AST" = 0 ] && printf '    %6s  %-14s %s\n' "$TAG" "assert unjudged" \
          "it violated but the control could not be run"
        ;;
    esac
  fi

  if [ "$HAS_PROBE" = 1 ] || [ "$HAS_LEAK" = 1 ]; then
    WT="$OBSDIR/$cid.$KERNEL.$TAG.trigger"
    rm -f "$WT".leak.scan[012].txt "$MUTDIR/$n/leak.json"
    printf '%s' "$RJSON" > "$MUTDIR/$n/run.json"
    KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" read "$H0" "$WT" \
      2>&1 | sed 's/^/      /' || true
    KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" clean "$H0" "$WT" \
      2>&1 | sed 's/^/      /' || true
    MVERD=unjudged
    if [ "$HAS_PROBE" = 1 ] && [ -s "$WT.obs.json" ]; then
      PROBE_HITS=$(python3 "$S4/bin/s4_drove.py" --count-hits "$WT.obs.json" \
        2>/dev/null || echo 0)
      RJSON=$(printf '%s' "$RJSON" | python3 "$S4/bin/s4_drove.py" \
        --s3 "$TEST/run/$cid.json" --trigger-hits "$PROBE_HITS" \
        2>/dev/null || printf '%s' "$RJSON")
      RPC_REQUIRED=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: print('1' if json.load(sys.stdin).get('s3_response_requires_rpc') else '0')
except Exception: print('0')" 2>/dev/null)
      if [ "$RPC_REQUIRED" = 1 ] && [ "$PROBE_HITS" -eq 0 ] \
         && [ "$DROVE_COUNTED" = 0 ]; then
        RPCWHY=$(rpc_alive) || {
          LAB_UNSTABLE=1; VERDICT=blocked
          say "{\"n\":$n,\"trial\":$tri,\"lab_unstable\":\"rpc_null_failed\"}"
          printf '    %6s  %-14s %s\n' "$TAG" "lab unstable" "$RPCWHY"
          echo " !! $RPCWHY - **stopping**. The 'not reproduced' of this pair is not a refutation."
          break
        }
        RJSON=$(printf '%s' "$RJSON" | python3 "$S4/bin/s4_drove.py" \
          --s3 "$TEST/run/$cid.json" --trigger-hits "$PROBE_HITS" --rpc-alive \
          2>/dev/null || printf '%s' "$RJSON")
        DROVE=yes; NDROVE=$((NDROVE+1)); DROVE_COUNTED=1
      fi
      printf '%s' "$RJSON" > "$MUTDIR/$n/run.json"
      if [ "$PROBE_HITS" -gt 0 ] && [ "$DROVE_COUNTED" = 0 ]; then
        NDROVE=$((NDROVE+1)); DROVE_COUNTED=1; DROVE=yes
      fi
      DROVE_BASIS=$(printf '%s' "$RJSON" | python3 -c "
import json,sys
try: print(','.join(json.load(sys.stdin).get('s4_drove_basis') or []))
except Exception: print('')" 2>/dev/null)
      python3 - "$WT.obs.json" "$MUTDIR/$n/run.json" <<'PY'
import json, pathlib, sys
o = json.loads(pathlib.Path(sys.argv[1]).read_text())
p = pathlib.Path(sys.argv[2])
r = json.loads(p.read_text()) if p.is_file() else {}
o["run"] = {"run": r.get("run"),
            "drove_path": r.get("s4_drove_path", r.get("drove_path")),
            "drove_basis": r.get("s4_drove_basis") or [],
            "trigger_observation_hits": r.get("trigger_observation_hits", 0)}
pathlib.Path(sys.argv[1]).write_text(json.dumps(o, ensure_ascii=False))
PY
      KERNEL="$KERNEL" python3 "$S2/bin/probe_oracle.py" --judge "$H0" "$WT.obs.json" \
        --kernel "$KERNEL" > "$MUTDIR/$n/probe.trigger.json" 2>/dev/null
      PST=$?
      CARG2=none
      if [ "$PST" = 0 ]; then
        if python3 "$S2/bin/assert_oracle.py" --control-seed \
             "$MUTDIR/$n/harness.json" "$MUTDIR/$n/seed.json" \
             "$MUTDIR/$n/control.seed.json" >/dev/null 2>&1; then
          WC="$OBSDIR/$cid.$KERNEL.$TAG.control"
          KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" arm "$H0" "$WC" \
            >/dev/null 2>&1 || true
          fx_reset; mark_zone control
          cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$MUTDIR/$n/control.seed.json" \
            && cli "sudo rm -f /tmp/$cid.control.json" </dev/null \
            && cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
                 python3 $GUEST_LAB/3/bin/run_harness.py \
                 $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
                 --out /tmp/$cid.control.json" </dev/null >/dev/null 2>&1
          cli "cat /tmp/$cid.control.json" </dev/null > "$MUTDIR/$n/control.run.json" 2>/dev/null
          KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" read "$H0" "$WC" \
            >/dev/null 2>&1 || true
          KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" clean "$H0" "$WC" \
            >/dev/null 2>&1 || true
          if [ -s "$WC.obs.json" ]; then
            python3 - "$WC.obs.json" "$MUTDIR/$n/control.run.json" <<'PY'
import json, pathlib, sys
o = json.loads(pathlib.Path(sys.argv[1]).read_text())
p = pathlib.Path(sys.argv[2])
r = json.loads(p.read_text()) if p.is_file() and p.read_text().strip() else {}
o["run"] = {"run": r.get("run"), "drove_path": r.get("drove_path")}
pathlib.Path(sys.argv[1]).write_text(json.dumps(o, ensure_ascii=False))
PY
            KERNEL="$KERNEL" python3 "$S2/bin/probe_oracle.py" --judge "$H0" \
              "$WC.obs.json" --kernel "$KERNEL" \
              > "$MUTDIR/$n/probe.control.json" 2>/dev/null
            [ -s "$MUTDIR/$n/probe.control.json" ] && CARG2="$MUTDIR/$n/probe.control.json"
          fi
        fi
      fi
      MVERD=$(python3 "$S2/bin/assert_oracle.py" --combine \
                "$MUTDIR/$n/probe.trigger.json" "$CARG2" 2>/dev/null \
              | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('verdict') or 'unjudged')
except Exception: print('unjudged')")
    fi
    if [ "$HAS_LEAK" = 1 ] && [ -f "$WT.leak.scan2.txt" ]; then
      python3 "$S2/bin/probe_oracle.py" --leak "$H0" "$WT.leak.before.txt" \
        "$WT.leak.scan1.txt" "$WT.leak.scan2.txt" --run "$MUTDIR/$n/run.json" \
        > "$MUTDIR/$n/leak.json" 2>/dev/null
      MVERD=$(python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
print('reported' if d.get('verdict')=='violated' else d.get('verdict') or 'unjudged')" \
        "$MUTDIR/$n/leak.json" 2>/dev/null || echo unjudged)
    fi
    AFILE="$AFILE" python3 - "$n" "$tri" "$MVERD" "$MUTDIR/$n" \
      "$([ "$HAS_LEAK" = 1 ] && echo leak || echo probe)" <<'PY'
import json, os, pathlib, sys
n, tri, verd, d, kind = (int(sys.argv[1]), int(sys.argv[2]), sys.argv[3],
                         pathlib.Path(sys.argv[4]), sys.argv[5])


def L(name):
    p = d / name
    try:
        return json.loads(p.read_text()) if p.is_file() else None
    except ValueError:
        return None


rec = {"n": n, "trial": tri, "verdict": verd, "oracle_kind": kind,
       "trigger": L("probe.trigger.json") or L("leak.json"),
       "control": L("probe.control.json")}
rec["why"] = {"reported": "it violated under the trigger and satisfied under the control (the leak is in both "
                          "scans and goes through the target function)",
              "control_contradicts": "it violated under the control too - this input is not the cause",
              "inverted_suspected": "the trigger satisfied and the control violated - the expression "
                                    "looks inverted",
              "satisfied": "the observation matches the expectation",
              "unjudged": "it could not be told"}.get(verd, verd)
import datetime as _dt
rec["at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
if os.environ.get("CONFIRM_RUN"):
    rec["_confirm"] = os.environ["CONFIRM_RUN"]
with open(os.environ["AFILE"], "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
PY
    case "$MVERD" in
      reported) ASSERT_HIT=1
        printf '    %6s  %-14s %s\n' "$TAG" "probe viol" "the trigger violated + the control satisfied" ;;
      control_contradicts)
        printf '    %6s  %-14s %s\n' "$TAG" "ctl refuted" "it violated under the control too" ;;
      inverted_suspected)
        printf '    %6s  %-14s %s\n' "$TAG" "expr inverted" \
          "the trigger satisfied + the control violated - the expression has to be fixed" ;;
    esac
  fi
  if [ "$DROVE" != yes ] && [ "$SRV_DEAD" != 1 ] && [ "$HAS_PROBE" = 1 ]; then
    RPCWHY=$(rpc_alive) || {
      LAB_UNSTABLE=1; VERDICT=blocked
      say "{\"n\":$n,\"trial\":$tri,\"lab_unstable\":\"rpc_null_failed\"}"
      printf '    %6s  %-14s %s\n' "$TAG" "lab unstable" "$RPCWHY"
      echo " !! $RPCWHY - **stopping**. The 'not reproduced' of this pair is not a refutation."
      break
    }
  fi
  DEADWHY=$(alive) || true
  logrow() {
    say "$(RWHY="$RWHY" DROVE_BASIS="$DROVE_BASIS" python3 -c "
import json, os, sys
r = {'n': int(sys.argv[1]), 'trial': int(sys.argv[2]), 'run_exit': int(sys.argv[3]),
     'drove': sys.argv[4], 'report': sys.argv[5]}
if os.environ.get('CONFIRM_RUN'):
    r['_confirm'] = os.environ['CONFIRM_RUN']
w = os.environ.get('RWHY') or ''
if w:
    r['run_why'] = w
b = [x for x in (os.environ.get('DROVE_BASIS') or '').split(',') if x]
if b:
    r['drove_basis'] = b
if len(sys.argv) > 7 and sys.argv[6]:
    r[sys.argv[6]] = sys.argv[7]
print(json.dumps(r, ensure_ascii=False))" "$n" "$tri" "$RUNST" "$DROVE" "$KIND" "${1:-}" "${2:-}")"
  }
  if [ -n "$DEADWHY" ]; then
    logrow server_dead "$DEADWHY"
    printf '    %6s  %-14s %s\n' "$TAG" "server died" "$DEADWHY"
    VERDICT=crashed; HIT_N=$n; HIT_DIR="$MUTDIR"
    echo "  * the server died - stopping. $DEADWHY"
    if [ "${CRASH_SKIP:-0}" != 1 ] && ! labcheck_ok crash_confirm; then
      echo "     skipping the crash confirmer - $LABCHECK_WHY"
    elif [ "${CRASH_SKIP:-0}" != 1 ]; then
      . "$S4/bin/crash_confirm.sh"
      if confirm_crash "$MUTDIR/$n"; then
        CRASH_CONFIRMED=1
        echo "     * it died repeatedly under the trigger only - raising it as a target report of the crash oracle"
      else
        CRASH_CONFIRMED=0
      fi
    fi
    echo "     **It goes as far as \"it died\". Whether it is a vulnerability is for a person to say.**"
    break
  fi
  logrow
  printf '    %6s  %-12s %-7s %s\n' "$TAG" "$KIND" "$DROVE" "$(python3 -c "
import json,sys; print(' | '.join(json.load(open(sys.argv[1]))['what'])[:84])" "$W")"
  [ "$DROVE" = yes ] || [ -z "$RWHY" ] || printf '            └ %s\n' "${RWHY:0:150}"

  if [ "$NEXEC" = 1 ] && [ "$DROVE" = "no:setup_failed" ]; then
    VERDICT=blocked
    SETUP_FAIL="${RWHY:-no reason given}"
    echo "  !! the first run (execution $n, the seed untouched) failed at setup - stopping."
    echo "     the reason: $SETUP_FAIL"
    echo "     the facility is not ready. Repeating the seed would fail for the same reason every time."
    break
  fi

  if [ "$ASSERT_HIT" = 1 ] && [ "$CONFIRM" = 0 ]; then
    VERDICT=oracle_hit; HIT_N=$n; HIT_DIR="$MUTDIR"
    echo "  * the oracle broke and **the control satisfied** - stopping."
    echo "     the verdict comes after the reports are classified (a target report is needed for reported)."
    break
  fi
  if [ "$KIND" = target ] && [ "$CONFIRM" = 0 ]; then
    VERDICT=reported; HIT_N=$n; HIT_DIR="$MUTDIR"
    echo "  * a report with the target function on the stack - stopping."
    echo " **It goes as far as \"a report fired\". Whether it is a vulnerability is for a person to say (README).**"
    break
  fi
done
break
done
FUZZ_S=$((SECONDS - T0))
echo "  fuzzing ${FUZZ_S} s · ${NEXEC} runs · $((BATCH + 1)) batches (the budget is ${TIME_BUDGET} s)"

if [ "$SRV_DEAD" != 1 ] && [ -z "$SETUP_FAIL" ]; then
  echo "  the last collection - waiting for reports that come after the callback timeout (${TAIL_WAIT} s)"
  sleep "$TAIL_WAIT"
  if [ "$HAS_LOG" = 1 ] && [ -n "$LOG_MASKS" ]; then
    srv "sudo sysctl -q -w $(printf '%s' "$LOG_MASKS" | sed 's/=-1/=0/g')" \
      </dev/null >/dev/null 2>&1 || true
  fi
  TAILMSG=$(srv 'sudo dmesg --read-clear' </dev/null 2>/dev/null)
  if [ -n "$TAILMSG" ]; then
    printf '\n===== the last collection =====\n%s\n' "$TAILMSG" >> "$DM"
    TCLS=$(printf '%s\n' "$TAILMSG" | PREP="$PREP" S2="$S2" \
             python3 "$S4/bin/oracle.py" - --cand "$cid" --harness "$H0" \
             --kernel "$KERNEL" --json --baseline "$BASE" --background "$BG" \
             2>/dev/null)
    if [ -n "$TCLS" ]; then
      TCF="$OUT/fuzz/dmesg/$cid.$KERNEL.tail.class.json"
      printf '%s' "$TCLS" > "$TCF"
      read -r t s o < <(python3 - "$TCF" <<'PY'
import json, pathlib, sys
try:
    c = (json.loads(pathlib.Path(sys.argv[1]).read_text()) or {}).get("counts") or {}
except Exception:
    print("")
else:
    print(c.get("target", 0), c.get("in_scope", 0), c.get("out_of_scope", 0))
PY
)
      if [ -z "${t:-}" ]; then
        NORACLE=$((NORACLE+1))
        echo "    !! could not read the classification of the last collection ($TCF) - it is not 'no report'"
      else
        NREP_T=$((NREP_T+t)); NREP_S=$((NREP_S+s)); NREP_O=$((NREP_O+o))
        echo "    the last collection: target $t · in_scope $s · out_of_scope $o"
        if [ "$t" -gt 0 ] && [ "$VERDICT" = exhausted ]; then VERDICT=reported; fi
      fi
    fi
  fi
  _tdead=""
  [ "$CONFIRM" = 1 ] && _tdead=$(alive 2>/dev/null || true)
  if [ -n "${_tdead:-}" ]; then
    SRV_DEAD=1
    echo "    !! the server died or came up again in the tail window - this phase is not measured: $_tdead"
    unmrow "${CONFIRM_ONLY:-main}${CONFIRM_I:-}" server_dead "tail: $_tdead"
  fi
fi

if [ "$CONFIRM" = 1 ] && [ "${NOTRAFFIC_N:-0}" -gt 0 ] && [ "$SRV_DEAD" != 1 ] \
   && { [ -z "$CONFIRM_ONLY" ] || [ "$CONFIRM_ONLY" = notraffic ]; }; then
  NT_SECS="${NT_SECS:-$(( (SECONDS - T0) / (NRUN > 0 ? NRUN : 1) + 5 ))}"
  [ "$NT_SECS" -lt 10 ] && NT_SECS=10
  echo " the no-traffic control ${NOTRAFFIC_N} times - leaving it ${NT_SECS} s each with no harness sent"
  _ni=0
  [ -z "$CONFIRM_ONLY" ] || _ni=$((CONFIRM_I - 1))
  while [ "$_ni" -lt "$NOTRAFFIC_N" ]; do
    _ni=$((_ni + 1))
    [ -z "$CONFIRM_ONLY" ] || [ "$_ni" = "$CONFIRM_I" ] || break
    WN="$OBSDIR/$cid.$KERNEL.nt$_ni"
    rm -f "$WN".leak.scan[012].txt "$WN.leak.before.txt" "$WN.leak.json" "$WN.armed.txt" "$WN.obs.json" "$WN.trace.txt" "$WN.probe.json" "$WN.log.json" "$WN.dmesg.txt"
    fx_reset
    srv 'sudo dmesg --read-clear' </dev/null >/dev/null 2>&1 || true
    _arm=0
    if [ "$HAS_PROBE" = 1 ] || [ "$HAS_LEAK" = 1 ]; then
      KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" arm "$H0" "$WN" \
        >/dev/null 2>&1 || _arm=$?
      [ "$_arm" = 0 ] || echo "    !! could not attach the observation of no traffic $_ni ($_arm)"
    fi
    mark_zone notraffic
    sleep "$NT_SECS"
    if [ "$HAS_PROBE" = 1 ] || [ "$HAS_LEAK" = 1 ]; then
      KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" read "$H0" "$WN" \
        >/dev/null 2>&1 || true
      KERNEL="$KERNEL" S2="$S2" bash "$S4/bin/observe.sh" clean "$H0" "$WN" \
        >/dev/null 2>&1 || true
    fi
    if [ "$HAS_LEAK" = 1 ] && [ -f "$WN.leak.scan2.txt" ]; then
      KERNEL="$KERNEL" python3 "$S2/bin/probe_oracle.py" --leak "$H0" \
        "$WN.leak.before.txt" "$WN.leak.scan1.txt" "$WN.leak.scan2.txt" \
        --kernel "$KERNEL" > "$WN.leak.json" 2>/dev/null || true
    fi
    if [ "$HAS_PROBE" = 1 ]; then
      if [ "$_arm" = 0 ] && [ -s "$WN.obs.json" ]; then
        KERNEL="$KERNEL" python3 "$S2/bin/probe_oracle.py" --judge "$H0" \
          "$WN.obs.json" --kernel "$KERNEL" > "$WN.probe.json" 2>/dev/null || true
      else
        echo "    !! the observation of no traffic $_ni is missing or did not attach - it is not measured"
        rm -f "$WN.probe.json"
      fi
    fi
    NTNEW=$(srv 'sudo dmesg --read-clear' </dev/null 2>/dev/null)
    printf '\n===== no traffic %s (%s s) =====\n%s\n' "$_ni" "$NT_SECS" "$NTNEW" >> "$DM"
    printf '%s\n' "$NTNEW" | PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" - \
      --cand "$cid" --harness "$H0" --kernel "$KERNEL" --json \
      --baseline "$BASE" --background "$BG" > "$WN.class.json" 2>/dev/null || true
    echo "    no traffic $_ni/$NOTRAFFIC_N - dmesg $(printf '%s' "$NTNEW" | wc -l) lines"
    if [ "$HAS_LOG" = 1 ]; then
      printf '%s\n' "$NTNEW" > "$WN.dmesg.txt"
      python3 "$S2/bin/log_oracle.py" --judge "$H0" "$WN.dmesg.txt" \
        > "$WN.log.json" 2>/dev/null || true
    fi
    if ! python3 -c "import json,sys;json.load(open(sys.argv[1]))" \
         "$WN.class.json" >/dev/null 2>&1; then
      echo "    !! could not read the classification of no traffic $_ni - this phase is not measured"
      rm -f "$WN.class.json"
      unmrow "notraffic$_ni" oracle_failed 1
    fi
    if [ -z "${BOOT0:-}" ] || [ "$(bootid)" != "$BOOT0" ]; then
      echo "    !! the server came up again in the no-traffic $_ni window - it is not measured"
      rm -f "$WN.class.json"
      unmrow "notraffic$_ni" server_dead "the boot_id changed (the no-traffic window)"
    fi
  done
fi

if [ "$CONFIRM" = 1 ] && [ "$HAS_LEAK" = 1 ] && [ "$SRV_DEAD" != 1 ] \
   && [ "${LEAK_SLAB:-1}" = 1 ] \
   && { [ -z "$CONFIRM_ONLY" ] || [ "$CONFIRM_ONLY" = trigger ]; }; then
  if [ -n "$CONFIRM_ONLY" ] && [ "${CONFIRM_I:-1}" = 1 ]; then
    rm -f "$OUT/fuzz/$cid.$KERNEL.slab_confirm.json"
  fi
  _slab_inputs_ok() {
    [ -f "$ROUND_DIR/4_fuzz/scope_caches.json" ] && return 0
    python3 "$S4/../bin/scope_caches.py" "$ROUND_DIR" >/dev/null 2>&1
    [ -f "$ROUND_DIR/4_fuzz/scope_caches.json" ] && return 0
    LABCHECK_WHY="there is no list of in-scope dedicated caches (4_fuzz/scope_caches.json) - bin/scope_caches.py makes it"
    return 1
  }
  if ! _slab_inputs_ok || ! labcheck_ok leak_slab; then
    SLAB_SKIP="$LABCHECK_WHY"
    echo " skipping the slab confirmation - $LABCHECK_WHY"
    SP="$OUT/fuzz/$cid.$KERNEL.slab_confirm.json" WHY="$LABCHECK_WHY" CR="${CONFIRM_RUN:-}" python3 - <<'PYSK'
import json, os, pathlib
p = pathlib.Path(os.environ["SP"])
cr = os.environ.get("CR") or ""
d = {}
if p.is_file():
    try:
        d = json.loads(p.read_text()) or {}
    except ValueError:
        d = {}
if d.get("confirm_run") != cr:
    d = {}
d.update({"runs": int(d.get("runs") or 0),
          "reported": int(d.get("reported") or 0),
          "counted": int(d.get("counted") or 0),
          "unmeasured": int(d.get("unmeasured") or 0),
          "skipped": int(d.get("skipped") or 0) + 1,
          "skipped_why": os.environ.get("WHY") or "",
          "confirm_run": cr,
          "rule": ""})
_t = pathlib.Path(str(p) + ".tmp")
_t.write_text(json.dumps(d, ensure_ascii=False) + chr(10),
              encoding="utf-8")
os.replace(_t, p)
PYSK
  else
    . "$S4/bin/leak_slab.sh"
    _si=0; _sok=0
    _sn="$CONFIRM_N"
    if [ -n "$CONFIRM_ONLY" ]; then
      _sn=1
      _sp="$OUT/fuzz/$cid.$KERNEL.slab_confirm.json"
      if [ "${CONFIRM_I:-1}" = 1 ]; then
        rm -f "$_sp"
      fi
      if [ -f "$_sp" ]; then
        _si=$(python3 -c "import json,sys;print(int((json.load(open(sys.argv[1])) or {}).get('runs') or 0))" "$_sp")
        _sok=$(python3 -c "import json,sys;print(int((json.load(open(sys.argv[1])) or {}).get('reported') or 0))" "$_sp")
        _sn=$((_si + 1))
      fi
    fi
    _unm=0
    if [ -n "$CONFIRM_ONLY" ] && [ -f "${_sp:-}" ]; then
      _unm=$(python3 -c "import json,sys;print(int((json.load(open(sys.argv[1])) or {}).get('unmeasured') or 0))" "$_sp")
      _ssk=$(python3 -c "import json,sys;print(int((json.load(open(sys.argv[1])) or {}).get('skipped') or 0))" "$_sp")
    fi
    while [ "$_si" -lt "$_sn" ]; do
      _si=$((_si + 1))
      leak_slab "$MUT/$CONFIRM_I"; _lrc=$?
      if [ -z "${BOOT0:-}" ] || [ "$(bootid)" != "$BOOT0" ]; then
        echo " !! the server came up again during the slab measurement - counting it as not measured"
        unmrow "${CONFIRM_ONLY:-main}${CONFIRM_I:-}" server_dead \
          "the boot_id changed (the slab measurement)"
        _lrc=2
      fi
      _lsj="$OUT/fuzz/$cid.$KERNEL.leakslab.json"
      _tag="${CONFIRM_RUN:-norun}.${CONFIRM_ONLY:-all}.${CONFIRM_I:-1}"
      if [ "$_lrc" != 2 ]; then
        [ -f "$_lsj" ] && cp -f "$_lsj" \
          "$OUT/fuzz/$cid.$KERNEL.leakslab.$_tag.json" 2>/dev/null || true
        for _w in base t1 t2 t3 cbase c2 c3; do
          _sf="$OBSDIR/$cid.$KERNEL.slab.$_w.txt"
          [ -f "$_sf" ] && cp -f "$_sf" \
            "$OBSDIR/$cid.$KERNEL.slab.$_w.$_tag.txt" 2>/dev/null || true
        done
      fi
      case "$_lrc" in
        0)
          if _sc=$(python3 "$S4/../bin/slab_count.py" count --round "$ROUND_DIR" \
                     --pair "$cid" --kernel "$KERNEL" --leakslab "$_lsj" 2>&1); then
            _sok=$((_sok + 1))
            echo " a cluster cache grew - counting it: $(printf '%s' "$_sc" | cut -c1-200)"
          else
            echo " no cluster cache grew - not counting it: $(printf '%s' "$_sc" | cut -c1-200)"
          fi
          ;;
        2)
          _si=$((_si - 1)); _unm=$((_unm + 1))
          echo " the slab could not be measured - stopping without putting it in the denominator (not measured)"
          break
          ;;
        *)
          echo "     slab: measured but it did not grow (not a reproduction)"
          ;;
      esac
    done
    SP="$OUT/fuzz/$cid.$KERNEL.slab_confirm.json" CR="${CONFIRM_RUN:-}" RUNS="$_si" REP="$_sok" UNM="$_unm" python3 - <<'PYSW'
import json, os, pathlib
p = pathlib.Path(os.environ["SP"])
cr = os.environ.get("CR") or ""
d = {}
if p.is_file():
    try:
        d = json.loads(p.read_text()) or {}
    except ValueError:
        d = {}
if d.get("confirm_run") != cr:
    d = {}
n = int(os.environ["RUNS"]); r = int(os.environ["REP"])
d.update({"runs": n, "reported": r, "counted": r,
          "unmeasured": int(os.environ["UNM"]),
          "skipped": int(d.get("skipped") or 0),
          "skipped_why": d.get("skipped_why") or "",
          "confirm_run": cr,
          "rule": ""})
_t = pathlib.Path(str(p) + ".tmp")
_t.write_text(json.dumps(d, ensure_ascii=False) + chr(10),
              encoding="utf-8")
os.replace(_t, p)
PYSW
    echo " the slab confirmation: reproductions counted by a cluster cache $_sok/$_si · not measured $_unm"
  fi
fi

if [ "$CONFIRM" = 1 ] && [ "${NORACLE:-0}" -gt 0 ]; then
  echo " ${NORACLE} oracles failed - this phase is not measured"
  unmrow "${CONFIRM_ONLY:-main}${CONFIRM_I:-}" oracle_failed "$NORACLE"
fi

if [ "$CONFIRM" = 1 ]; then
  AFILE="$AFILE" CONFIRM_N="$CONFIRM_N" SRC="$AFILE_CONFIRM" \
    CONFIRM_ONLY="$CONFIRM_ONLY" CONFIRM_I="$CONFIRM_I" \
    CONFIRM_RESET="${CONFIRM_RESET:-}" CONFIRM_ORDER="${CONFIRM_ORDER:-}" \
    RECYCLE_FAILED="${RECYCLE_FAILED:-0}" CLD_WIPED="${CLD_WIPED:-0}" \
    CONTROL_KIND="${CONTROL_KIND:-base_seed}" NTDIR="$OBSDIR" \
    CLSDIR="$OBSDIR" BASE_OVERLAP="${BASE_OVERLAP:-$(
      OUTD="$OUT/.." CID="$cid" KERN="$KERNEL" python3 - <<'PYBO2'
import json, os, pathlib
dm = pathlib.Path(os.environ["OUTD"]) / "fuzz/dmesg"
cid, kern = os.environ["CID"], os.environ["KERN"]
KEYS = ("target_reports", "in_scope_reports", "reports",
        "background_reports", "out_of_scope_reports")


def heads(d, only_target=False):
    out = set()
    for r in (d.get("reports") or []):
        if not r.get("head"):
            continue
        if only_target and r.get("kind") != "target":
            continue
        out.add(str(r["head"])[:110])
    if not only_target:
        for k in KEYS:
            for r in (d.get(k) or []):
                if r.get("head"):
                    out.add(str(r["head"])[:110])
    return out


mine, base = set(), set()
for p in dm.glob(f"{cid}.{kern}.*.class.json"):
    if ".baseline." in p.name:
        continue
    try:
        mine |= heads(json.loads(p.read_text()), only_target=True)
    except Exception:
        pass
_rd = dm.parent.parent.parent
_lsp = _rd / "4_fuzz/lab_signatures.json"
if _lsp.is_file():
    try:
        _all = json.loads(_lsp.read_text())
        _img = "none:no-frozen-image"
        _res = _rd / "4_fuzz/fuzz" / f"{cid}.{kern}.json"
        if _res.is_file():
            _st = (json.loads(_res.read_text()).get("_stamp") or {})
            if _st.get("fixture_reset"):
                _img = str(_st["fixture_reset"])
        base |= set((_all.get(_img) or {}).keys())
    except Exception:
        pass
if not base:
    for p in dm.glob("*.baseline.class.json"):
        try:
            base |= heads(json.loads(p.read_text()))
        except Exception:
            pass
print(1 if (mine & base) else 0)
PYBO2
    )}" \
    MUTD="$MUT" HAS_PROBE="$HAS_PROBE" HAS_LEAK="$HAS_LEAK" SLAB_SKIP="${SLAB_SKIP:-}" HAS_LOG="${HAS_LOG:-0}" \
    SLABF="$OUT/fuzz/$cid.$KERNEL.slab_confirm.json" \
    RUNLOG="$OUT/fuzz/$cid.$KERNEL.jsonl" \
    python3 - "$OUT/../fuzz/$cid.$KERNEL.afile_confirm.json" "$cid" "$KERNEL" <<'PYCONF'
import datetime, json, os, pathlib, sys

res, cid, kern = sys.argv[1], sys.argv[2], sys.argv[3]
n = int(os.environ.get("CONFIRM_N") or 3)
rows = []
af = pathlib.Path(os.environ.get("AFILE") or "")
if af.is_file():
    for line in af.read_text(errors="replace").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
_since = ""
if os.environ.get("CONFIRM_RUN"):
    _s = os.environ["CONFIRM_RUN"]
    if len(_s) >= 15 and _s[8] == "T":
        _since = (f"{_s[0:4]}-{_s[4:6]}-{_s[6:8]}T"
                  f"{_s[9:11]}:{_s[11:13]}:{_s[13:15]}")
_meid = os.environ.get("CONFIRM_RUN") or ""
if _meid and any(r.get("_confirm") for r in rows):
    rows = [r for r in rows if r.get("_confirm") == _meid]
elif _since:
    rows = [r for r in rows
            if r.get("at") and str(r["at"])[:19] >= _since]
trig = {r.get("n") for r in rows
        if r.get("verdict") == "reported" and isinstance(r.get("n"), int)
        and 1 <= r["n"] <= n}
ctl = {r.get("n") for r in rows
       if r.get("verdict") == "reported" and isinstance(r.get("n"), int)
       and 101 <= r["n"] <= 100 + n}
alone = {r.get("n") for r in rows
         if r.get("verdict") == "reported" and isinstance(r.get("n"), int)
         and 201 <= r["n"] <= 200 + n}
kinds = sorted({r.get("oracle_kind") for r in rows if r.get("oracle_kind")})
_rl = []
_rlp = pathlib.Path(os.environ.get("RUNLOG") or "")
if _rlp.is_file():
    for line in _rlp.read_text(errors="replace").splitlines():
        if line.strip():
            try:
                _rl.append(json.loads(line))
            except ValueError:
                pass
_cr = os.environ.get("CONFIRM_RUN") or ""
_mine = [r for r in (_rl or rows)
         if not _cr or r.get("_confirm") == _cr]
_last = {}
for r in _mine:
    if isinstance(r.get("n"), int) and "drove" in r:
        _last[r["n"]] = r
drove = {i for i, r in _last.items() if r.get("drove") == "yes"}
seen = {i for i in _last}
ctl_ran = len([i for i in range(101, 101 + n) if i in drove])
trig_ran = len([i for i in range(1, 1 + n) if i in drove])
_done = (len([i for i in range(1, 1 + n) if i in seen]) >= n
         and len([i for i in range(101, 101 + n) if i in seen]) >= n)
ckind = os.environ.get("CONTROL_KIND") or "base_seed"
if ckind != "declared":
    alone = set(ctl)

slab = {}
_sp = pathlib.Path(os.environ.get("SLABF") or "")
if _sp.is_file():
    try:
        slab = json.loads(_sp.read_text())
    except ValueError:
        slab = {}
if slab and _cr and slab.get("confirm_run") != _cr:
    slab = {}

def _has(k):
    _e = os.environ.get("HAS_" + k.upper())
    if _e in ("0", "1"):
        return _e == "1"
    return k in kinds


nt_runs, nt_hit, nt_heads = 0, 0, []
nt_unm = []
_lunj, _lsame, _lbg = {}, [], {}


def _lsig(r):
    return "|".join((r.get("frames") or [])[:8]) or str(r.get("key") or "?")


def _leakj(i):
    p = pathlib.Path(os.environ.get("MUTD") or ".") / str(i) / "leak.json"
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _lsplit(x):
    if (x.get("verdict") or "") != "unjudged":
        return "", {}
    c = x.get("counts") or {}
    if c.get("scan1") is None:
        return "A", {}
    sg = {}
    for r in (x.get("kept") or []):
        _s = _lsig(r)
        sg[_s] = sg.get(_s) or bool(r.get("in_both"))
    if not sg:
        return "", {}
    return ("B1" if any(sg.values()) else "B2"), sg


_tsig = {_lsig(r) for _i in range(1, n + 1)
         for r in (_leakj(_i).get("reports") or [])}
for q in sorted(pathlib.Path(os.environ.get("NTDIR") or ".").glob(
        f"{cid}.{kern}.nt*.class.json")):
    try:
        d = json.loads(q.read_text())
    except ValueError:
        continue
    nt_runs += 1
    tr = d.get("target_reports") or []
    if tr:
        nt_hit += 1
        nt_heads += [str(r.get("head") or "")[:110] for r in tr]
    _ntag0 = q.name.split(".")[-3]

    def _ntj(suf, _q=q):
        _p = _q.parent / _q.name.replace(".class.json", suf)
        if not _p.is_file():
            return None
        try:
            return json.loads(_p.read_text())
        except ValueError:
            return None

    if _has("probe"):
        _pj = _ntj(".probe.json")
        _ao = _ntj(".obs.json") or {}
        if _pj is None:
            nt_unm.append(_ntag0 + "(no probe verdict - it could not be attached or read)")
        elif (_ao.get("armed", 1) < (_ao.get("armed_want") or 0)
              or ("armed_slab" in _ao and not _ao["armed_slab"])):
            nt_unm.append(
                _ntag0 + "(the probe did not attach - armed %s/%s · slab %s)"
                % (_ao.get("armed"), _ao.get("armed_want"),
                   _ao.get("armed_slab")))
        else:
            _phit = sum(int((((o.get("observed") or {}).get("probe") or {})
                             .get("n")) or 0)
                        for o in (_pj.get("oracles") or []))
            if _pj.get("verdict") in ("violated", "reported"):
                nt_hit += 1
                nt_heads.append("PROBE (no traffic - violated · hits %d)" % _phit)
            elif _phit and _pj.get("verdict") != "satisfied":
                nt_unm.append(_ntag0 + "(probe hits %d · it cannot be told)" % _phit)
    if _has("log"):
        _gj = _ntj(".log.json")
        if _gj is None:
            nt_unm.append(_ntag0 + "(no log verdict)")
        elif _gj.get("verdict") in ("violated", "reported"):
            nt_hit += 1
            nt_heads.append("LOG (no traffic - the declared line fired)")
        elif _gj.get("verdict") != "satisfied":
            nt_unm.append(_ntag0 + "(the log cannot be told)")
    if _has("leak") and _ntj(".leak.json") is None:
        nt_unm.append(_ntag0 + "(no leak verdict)")
    lk = q.parent / q.name.replace(".class.json", ".leak.json")
    if lk.is_file():
        try:
            _lj = json.loads(lk.read_text()) or {}
            if _lj.get("verdict") in ("reported", "violated"):
                nt_hit += 1
                nt_heads.append("LEAK (no traffic)")
            else:
                _nk, _nsg = _lsplit(_lj)
                _ntag = q.name.split(".")[-3]
                if _nk:
                    _lunj.setdefault("no traffic", {})[_ntag] = _nk
                _nsame = sorted(set(_nsg) & _tsig)
                if _nsame:
                    _nkk = "B1" if any(_nsg[s] for s in _nsame) else "B2"
                    nt_hit += 1
                    nt_heads.append("LEAK (no traffic - the same signature as the trigger%s)"
                                    % ("" if _nkk == "B1" else " · half"))
                    _lsame.append({"phase": "no traffic", "i": _ntag,
                                   "kind": _nkk, "sig": _nsame[0][:80]})
                if set(_nsg) - set(_nsame):
                    _lbg.setdefault("no traffic", []).extend(
                        sorted(set(_nsg) - set(_nsame)))
        except ValueError:
            pass

_cd = pathlib.Path(os.environ.get("CLSDIR") or ".")


def _cls_hit(lo):
    got = set()
    for i in range(lo + 1, lo + n + 1):
        q = _cd / f"{cid}.{kern}.{i}.class.json"
        if not q.is_file():
            continue
        try:
            d = json.loads(q.read_text())
        except ValueError:
            continue
        if any(r.get("kind") == "target" for r in (d.get("reports") or [])):
            got.add(i)
    return got


cls_trig, cls_ctl, cls_alone = _cls_hit(0), _cls_hit(100), _cls_hit(200)
basis = ("afile" if trig else "class" if cls_trig
         else "slab" if slab.get("runs") else "none")
trig |= cls_trig
ctl |= cls_ctl
alone = (alone | cls_alone) if ckind == "declared" else set(ctl)
hit = len(trig) if basis in ("afile", "class") else int(slab.get("reported") or 0)
san_only = (os.environ.get("SAN_ONLY") == "1"
            or (basis == "class" and not kinds))
_nt_ok = True if basis == "slab" else (nt_runs >= n)
_unm_rows = [r for r in _mine
             if r.get("unmeasured") and (_cr or not r.get("_confirm"))]
_unm_slab = int((slab or {}).get("unmeasured") or 0)


def _phase_of(i):
    if 1 <= i <= n:
        return "trigger"
    if 101 <= i <= 100 + n:
        return "control"
    if 201 <= i <= 200 + n:
        return "alone"
    return ""


_unj = {}
for _r in rows:
    if _r.get("verdict") != "unjudged" or not isinstance(_r.get("n"), int):
        continue
    _p = _phase_of(_r["n"])
    if not _p:
        continue
    if str(_r.get("oracle_kind")) != "leak":
        _unj.setdefault(_p, []).append(_r["n"])
        continue
    _k, _sg = _lsplit(_leakj(_r["n"]))
    _lunj.setdefault(_p, {})[str(_r["n"])] = _k or "?"
    if _k in ("", "A"):
        _unj.setdefault(_p, []).append(_r["n"])
        continue
    _same = sorted(set(_sg) & _tsig)
    if _same and _p in ("control", "alone"):
        (ctl if _p == "control" else alone).add(_r["n"])
        _lsame.append({"phase": _p, "i": _r["n"],
                       "kind": "B1" if any(_sg[s] for s in _same) else "B2",
                       "sig": _same[0][:80]})
    if set(_sg) - set(_same):
        _lbg.setdefault(_p, []).extend(sorted(set(_sg) - set(_same)))
unmeasured = (len(_unm_rows) + _unm_slab + len(nt_unm)
              + sum(len(v) for v in _unj.values()))
_unm_why = sorted({str(r.get("server_dead")
                       or ("%s oracles failed" % r.get("oracle_failed")))
                   for r in _unm_rows})
if _unm_slab:
    _unm_why.append("%d runs where the slab could not be measured" % _unm_slab)
for _w in nt_unm:
    _unm_why.append("no traffic %s" % _w)
for _p, _ns in sorted(_unj.items()):
    _unm_why.append("%s %s could not be judged(unjudged)"
                    % (_p, "·".join(str(x) for x in _ns)))
_lsame_bad = [] if san_only else _lsame
ok = (basis != "none" and hit == n and not nt_hit and _nt_ok
      and not unmeasured and not _lsame_bad
      and (san_only or (not ctl and ctl_ran == n)))
_slab_skip = (os.environ.get("SLAB_SKIP")
              or (slab or {}).get("skipped_why") or "")
_sskip = int((slab or {}).get("skipped") or 0)
if _sskip and basis in ("slab", "none"):
    unmeasured += _sskip
    _unm_why.append("skipped the slab phase %d - %s"
                    % (_sskip, ((slab or {}).get("skipped_why")
                                or _slab_skip)[:110]))
elif _slab_skip and basis == "none" and not ok:
    unmeasured += 1
    _unm_why.append("the slab could not be measured - " + _slab_skip[:120])
out = {
    "_why": "**it records the AFILE oracle confirming run**. "
            "On a new overlay it sends the exact seed execution that produced the report N times and "
            "the declared control (or base seed) N times. Reproduction N/N and control 0/N "
            "is confirmed. This value does not change the verdict - RESULT counts the automatic verdicts "
            "split into 'confirmed / not confirmed'.",
    "at": datetime.datetime.now().astimezone().isoformat(),
    "cand_id": cid, "kernel": kern, "n": n,
    "source_execution": os.environ.get("SRC"),
    "harness_stamp": (lambda p: (json.loads(p.read_text()).get("run") or {})
                      if p.is_file() else None)(
        pathlib.Path(os.environ.get("SRC") or ".") / "harness.json"),
    "oracle_kinds": kinds,
    "basis": basis,
    "baseline_overlap": os.environ.get("BASE_OVERLAP") == "1",
    "recycle_failed": os.environ.get("RECYCLE_FAILED") == "1",
    "reset": os.environ.get("CONFIRM_RESET") or "per pair(recycle + reboot)",
    "order": os.environ.get("CONFIRM_ORDER") or "trigger->control->alone->no traffic",
    "per_run_reboot": bool(os.environ.get("CONFIRM_ONLY")),
    "confirm_run": (os.environ.get("CONFIRM_RUN") or ""),
    "confirm_done": bool(_done or not os.environ.get("CONFIRM_ONLY")),
    "trigger_reported": hit, "trigger_runs": n,
    "control_kind": ckind,
    "control_reported": len(ctl), "control_runs": n,
    "control_ran": ctl_ran, "trigger_ran": trig_ran,
    "harness_alone": len(alone), "harness_alone_runs": n,
    "notraffic_reported": nt_hit, "notraffic_runs": nt_runs,
    "notraffic_heads": sorted(set(nt_heads))[:8],
    "notraffic_unmeasured": nt_unm,
    "slab_confirm": slab or None,
    "control_phase_note": ("slab not measured" if basis == "slab" else ""),
    "notraffic_phase_note": ("slab not measured" if basis == "slab" else ""),
    "alone_phase_note": ("slab not measured" if basis == "slab" else ""),
    "unmeasured": unmeasured,
    "unmeasured_why": _unm_why,
    "slab_skip": _slab_skip,
    "unjudged_phases": _unj,
    "leak_unjudged": _lunj,
    "leak_same_key": _lsame,
    "leak_background": {k: sorted(set(v))[:8] for k, v in _lbg.items()},
    "leak_key_basis": "the frame signature (the symbol names) - a crc is based on the object's content, so "
                      "it is not compared between runs (probe_oracle.py:546 · 547 · 573)",
    "notraffic_ran_n": nt_runs,
    "control_evidence": (("the control inside leak_slab was quiet %d/%d"
                          % (int(slab.get("reported") or 0), n))
                         if basis == "slab" else ""),
    "sanitizer_only": san_only,
    "verdict": ("running" if not (_done or not os.environ.get("CONFIRM_ONLY"))
                else ("not measured(a place to run again)" if unmeasured
                      else ("confirmed" if ok else "not confirmed"))),
    "grade_note": ("the lab reports it too(the target function matches)" if nt_hit else None),
    "why": (f"reproduction {hit}/{n}({basis}) · the control[{ckind}] {len(ctl)}/{n} · "
            f"no traffic {nt_hit}/{nt_runs} · harness_alone {len(alone)}/{n}"
            + (" · a sanitizer pair - the control field is only written down"
               if san_only else "")
            + (" · not measured in %d phases (%s)" % (unmeasured, "; ".join(_unm_why)[:160])
               if unmeasured else "")
            + ("" if ok else
               " — " + " · ".join(filter(None, [
                   f"the reproduction is {hit}/{n}" if hit != n else "",
                   "it fired under the control too" if ctl and not san_only else "",
                   (f"**the control could not be run (only {ctl_ran}/{n} ran)**"
                    if not san_only and ctl_ran < n else ""),
                   "**it fired under no traffic too (the lab produces it)**" if nt_hit else "",
                   ("**the same signature as the trigger fired under %s**"
                    % "·".join(sorted({str(x.get("phase"))
                                       for x in _lsame_bad}))
                    if _lsame_bad else ""),
                   "there is no basis for a reproduction" if basis == "none" else ""])))),
}
pathlib.Path(res).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n",
                             encoding="utf-8")
print(f" the confirmation: {out['verdict']} ({out['why']}) -> {res}")
PYCONF
  exit 0
fi

if [ "$NORACLE" -gt 0 ] && [ "$VERDICT" = exhausted ]; then
  VERDICT=error
  echo "  !! the oracle failed to run ${NORACLE} times - it is an error, not exhausted."
  echo "     with a dmesg that could not be judged, 'it did not reproduce' cannot be written."
fi

if [ "$VERDICT" = exhausted ] && [ "$NRUN" -gt 0 ] && [ "$NDROVE" -eq 0 ]; then
  VERDICT=blocked
  echo "  !! 0 of the ${NRUN} executions drove the path - it is blocked, not exhausted."
  echo "     what could not be shaken is not written down as 'it did not reproduce'."
fi

RUN_STATE=ran
[ "$CONFIRM" = 1 ] || python3 "$S4/bin/lab_sigs.py" build "$ROUND_DIR" \
  >/dev/null 2>&1 || true

BASE_OVERLAP=0
if [ "$CONFIRM" = 0 ] && [ "$VERDICT" = reported ] && [ "${HIT_N:--1}" -ge 0 ]; then
  BASE_OVERLAP=$(OUTD="$OUT" CID="$cid" KERN="$KERNEL" python3 - <<'PYBO'
import json, os, pathlib
dm = pathlib.Path(os.environ["OUTD"]) / "fuzz/dmesg"
cid, kern = os.environ["CID"], os.environ["KERN"]
KEYS = ("target_reports", "in_scope_reports", "reports",
        "background_reports", "out_of_scope_reports")


def heads(d, only_target=False):
    out = set()
    for r in (d.get("reports") or []):
        if not r.get("head"):
            continue
        if only_target and r.get("kind") != "target":
            continue
        out.add(str(r["head"])[:110])
    if not only_target:
        for k in KEYS:
            for r in (d.get(k) or []):
                if r.get("head"):
                    out.add(str(r["head"])[:110])
    return out


mine, base = set(), set()
for p in dm.glob(f"{cid}.{kern}.*.class.json"):
    if ".baseline." in p.name:
        continue
    try:
        mine |= heads(json.loads(p.read_text()), only_target=True)
    except Exception:
        pass
_rd = dm.parent.parent.parent
_lsp = _rd / "4_fuzz/lab_signatures.json"
if _lsp.is_file():
    try:
        _all = json.loads(_lsp.read_text())
        _img = "none:no-frozen-image"
        _res = _rd / "4_fuzz/fuzz" / f"{cid}.{kern}.json"
        if _res.is_file():
            _st = (json.loads(_res.read_text()).get("_stamp") or {})
            if _st.get("fixture_reset"):
                _img = str(_st["fixture_reset"])
        base |= set((_all.get(_img) or {}).keys())
    except Exception:
        pass
if not base:
    for p in dm.glob("*.baseline.class.json"):
        try:
            base |= heads(json.loads(p.read_text()))
        except Exception:
            pass
hit = sorted(mine & base)
if hit:
    print("1")
    import sys
    print("   the signature that overlapped: " + hit[0][:90], file=sys.stderr)
else:
    print("0")
PYBO
) || BASE_OVERLAP=0
  BASE_OVERLAP="${BASE_OVERLAP:-0}"
  [ "$BASE_OVERLAP" = 1 ] && echo " - the target signature of this pair **fired in the baseline too**. It goes through the no-traffic control"
fi

if [ "$CONFIRM" = 0 ] \
   && { [ "$VERDICT" = oracle_hit ] \
        || { [ "$VERDICT" = reported ] && [ "$BASE_OVERLAP" = 1 ]; }; } \
   && [ "${AFILE_CONFIRM_RUN:-1}" = 1 ] && [ "${HIT_N:--1}" -ge 0 ] \
   && [ -d "$HIT_DIR/$HIT_N" ]; then
  echo " - **confirming execution $HIT_N on a new overlay**"
  bash "$PREP/vm/run-lab.sh" recycle "$KERNEL" 2>&1 | sed 's/^/     /' || true
  _confirm_rc=0
  timeout --signal=TERM --kill-after=60 "$CONFIRM_LIMIT_S" \
  env AFILE_CONFIRM="$HIT_DIR/$HIT_N" CONFIRM_N="$CONFIRM_N" \
  CONFIRM_RUN="${CONFIRM_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}" \
  ROUND_DIR="$ROUND_DIR" CANDIDATE_LIMIT_S="$CONFIRM_LIMIT_S" \
  GEN="$GEN" TEST="${TEST:-}" OUT="$OUT" RNG_SEED="$RNG_SEED" \
  S4_REACH="${S4_REACH:-}" LAB_WORKER="${LAB_WORKER:-0}" \
    bash "$S4/bin/fuzz.sh" "$cid" "$KERNEL" 2>&1 | sed 's/^/     /' || _confirm_rc=${PIPESTATUS[0]}
  if [ "$_confirm_rc" = 124 ]; then
    echo "     !! the separate ${CONFIRM_LIMIT_S}s confirming-run cap expired"
    mkdir -p "$OUT/confirm_timeout"
    python3 - "$OUT/confirm_timeout/$cid.$KERNEL.json" "$CONFIRM_LIMIT_S" <<'PY'
import datetime, json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({
  "at": datetime.datetime.now().astimezone().isoformat(),
  "kind": "confirmation_timeout", "limit_s": int(sys.argv[2])}, indent=1) + "\n")
PY
  elif [ "$_confirm_rc" != 0 ]; then
    echo "     !! the confirming run did not get to the end - with no record it is 'not confirmed'"
  fi
fi

if [ "$HAS_LEAK" = 1 ] && [ "$VERDICT" != reported ] && [ "$VERDICT" != oracle_hit ] && [ "$VERDICT" != crashed ]    && [ "$SRV_DEAD" != 1 ] && [ -z "$SETUP_FAIL" ] && [ "${LEAK_SLAB:-1}" = 1 ]; then
  if ! labcheck_ok leak_slab; then
    echo " skipping the slab leak runner - $LABCHECK_WHY"
    LEAK_SLAB_SKIPPED="$LABCHECK_WHY"
  else
    . "$S4/bin/leak_slab.sh"
    if leak_slab "${HIT_DIR:-$MUT}/${HIT_N:-0}"; then
      VERDICT=reported
      echo " * the slab objects grow with every repeat and the control is quiet - it is a leak report"
      echo "     **It goes as far as \"it grew\". Whether it is a vulnerability is for a person to say.**"
    fi
  fi
fi

case "$VERDICT" in
  exhausted)     VERDICT=not_reproduced ;;
  blocked|error) VERDICT=not_reproduced; RUN_STATE="run failed" ;;
  input_unresponsive) VERDICT=not_reproduced; RUN_STATE="input-induced unresponsive candidate" ;;
esac
[ -n "$SETUP_FAIL" ] && { VERDICT=not_reproduced; RUN_STATE="run failed"; }
[ "${LAB_UNSTABLE:-0}" = 1 ] && [ -z "$SETUP_FAIL" ] && RUN_STATE="lab unstable"
if [ "${LAB_UNSTABLE:-0}" = 1 ] && [ "$CONFIRM" = 0 ]; then
  echo " - the lab is tangled. **It is brought up again before the next pair**"
  bash "$PREP/vm/run-lab.sh" recycle "$KERNEL" 2>&1 | sed 's/^/     /' || true
fi
[ "$TIMEUP" = 1 ] && echo "  (it did not reproduce within the time budget)"

judge_env() {
  NDROVE="$NDROVE" NORACLE="$NORACLE" TUNED="$TUNED" KTUNE="$KTUNE" RUN_STATE="$RUN_STATE" \
  LEAK_UNVERIFIED="$LEAK_UNVERIFIED" \
  AFILE="$AFILE" HAS_ASSERT="$HAS_ASSERT" \
  TIMEUP="$TIMEUP" TIME_BUDGET="$TIME_BUDGET" FUZZ_S="$FUZZ_S" BATCHES="$((BATCH + 1))" \
  LIMIT_HIT="$LIMIT_HIT" LIMIT="$LIMIT" JUDGE_NOTE="${JUDGE_NOTE:-}" AT="${AT:-}" \
  TUNE_FAIL="$TUNE_FAIL" TRIALS="$TRIALS" NEXEC="$NEXEC" SETUP_FAIL="$SETUP_FAIL" \
  KCMDLINE="$KCMDLINE" REBOOT_BEFORE="${REBOOT_BEFORE:-1}" \
  HAS_PROBE="$HAS_PROBE" HAS_LEAK="$HAS_LEAK" HAS_LOG="$HAS_LOG" \
  OBSDIR="$OBSDIR" MUTROOT="$MUT" BASELINE_POLLUTED="${BASELINE_POLLUTED:-0}" \
  HARNESS_SOURCE="${HARNESS_SOURCE:-current}" \
  LEAK_SLAB_SKIPPED="${LEAK_SLAB_SKIPPED:-}" \
  INPUT_UNRESP="$INPUT_UNRESP" INPUT_UNRESP_FILE="$INPUT_UNRESP_FILE" \
  PREP="$PREP" S2="$S2" S4="$S4" \
    "$@"
}
set -- "$RES" "$cid" "$KERNEL" "$VERDICT" "$HIT_N" "$NRUN" "$NSKIP" "$NFAIL" \
       "$NREP_T" "$NREP_S" "$NREP_O" "$HIT_DIR" "$BASE" "$DM" "$OUT" "$ROOT" "$H0"
judge_env python3 - "$@" <<'PYVERDICT'
import datetime, glob, json, os, pathlib, re, sys
(res, cid, kern, verdict, hit, nrun, nskip, nfail,
 rt, rs, ro, mut, base, dm, out, proj) = sys.argv[1:17]
hit = int(hit)
P = pathlib.Path
PROJ = P(proj)
sys.path.insert(0, str(PROJ / "4_Targeted_Fuzzing" / "bin"))
import oracle as _s4_oracle


def prov():
    import importlib.util
    d = {}
    p = PROJ / "2_LLM_Harness_Seed_Generator" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s2p", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    d.update(m.stamp())
    try:
        d["map_version"] = m.s0_map_version()
    except Exception:
        pass
    d["_why"] = ("the S2 hash at the time of the run. For the comparison with the input harness see `_stamp` "
                 "")
    return d


def stamp4(harness):
    import importlib.util
    p = PROJ / "4_Targeted_Fuzzing" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s4p", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    st = m.stamp(harness=harness, kernel=kern)
    cur = prov()
    hr = st.get("harness_run") or {}
    st["mismatch"] = sorted(k for k in ("s2_builder", "table_version",
                                        "lab_version", "map_version")
                            if hr.get(k) and cur.get(k) and hr[k] != cur[k])
    return st


CLASS_FILES = []

FIXTURE_REPORTS = []

OVERLAP = []


def reports(kind):
    def tag(path):
        f = P(path).name.split(".")
        t = f[2] if len(f) > 2 else ""
        return int(t) if t.isdigit() else t

    def key(path):
        t = tag(path)
        return (0, -1) if t == "baseline" else (2, 0) if t == "tail" else (1, t)

    o = []
    for f in sorted(glob.glob(f"{out}/fuzz/dmesg/{cid}.{kern}.*.class.json"), key=key):
        n = tag(f)
        try:
            c = json.loads(P(f).read_text())
        except (OSError, ValueError):
            continue
        CLASS_FILES.append(os.path.basename(f))
        for r in c.get("reports") or []:
            if r.get("zone") == "fixture":
                if kind in ("target", "in_scope", "out_of_scope"):
                    FIXTURE_REPORTS.append(
                        {"execution": n, "kind": kind, "head": r["head"],
                         "frames": r.get("frames"), "zone": "fixture",
                         "report_class": r.get("report_class")})
                continue
            if r.get("target_overlap") and kind == "background":
                OVERLAP.append({"execution": n, "head": r["head"],
                                "oracle_kind": "sanitizer",
                                "target_hit": r.get("target_hit"),
                                "zone": r.get("zone"),
                                "background_why": r.get("background_why"),
                                "report_class": r.get("report_class")})
            if r.get("kind") == kind:
                o.append({"execution": n, "head": r["head"], "frames": r["frames"],
                          "zone": r.get("zone") or "execution",
                          "oracle_kind": "sanitizer",
                          "background_why": r.get("background_why"),
                          "scope_tier": r.get("scope_tier"),
                          "report_class": r.get("report_class"),
                          "target_hit": r.get("target_hit"),
                          "scope_hit": r.get("scope_hit"), "text": r["text"]})
    return o


_SETUP_FAIL = os.environ.get("SETUP_FAIL") or ""

_ajudged = []
_af = os.environ.get("AFILE") or ""
if _af and P(_af).is_file():
    for _l in P(_af).read_text(errors="replace").splitlines():
        if _l.strip():
            try:
                _ajudged.append(json.loads(_l))
            except ValueError:
                pass

d = {
    "cand_id": cid, "kernel": kern,
    "at": os.environ.get("AT") or datetime.datetime.now().astimezone().isoformat(),
    "verdict": verdict,
    "run_state": os.environ.get("RUN_STATE") or "ran",
    "time_budget_s": int(os.environ.get("TIME_BUDGET") or 0),
    "time_budget_hit": os.environ.get("TIMEUP") == "1",
    "limit_hit": os.environ.get("LIMIT_HIT") == "1",
    "limit": int(os.environ.get("LIMIT") or 0),
    "setup_failed": _SETUP_FAIL or None,
    "verdict_why": {
        "reported": "a report with the target function on the stack fired. **Whether it is a vulnerability is for a person to say.**",
        "oracle_hit": "the oracle broke. The verdict comes after the reports are classified.",
        "crashed": "**the server died.** It is one of a boot_id change, the lockd thread dying or "
                   "ssh not answering. For whether it was confirmed again, see the `crash_confirm` field - "
                   "if it did not repeat it is 'it died but did not reproduce', and that pair's "
                   "result is **an unconfirmed death** (whether it is a vulnerability is for a person to say).",
        "not_reproduced": (
            "the trigger stopped responding repeatedly, a cleanly recycled control answered, and the pair "
            "was stopped early as an **input-induced unresponsive candidate**. See `input_induced_unresponsive`."
            if (os.environ.get("RUN_STATE") or "") == "input-induced unresponsive candidate" else
            "no target report fired within the set fuzzing time (it ran). It means it did not reproduce with "
            "this harness and the exact S2 seed, not that it is not a vulnerability."
            if (os.environ.get("RUN_STATE") or "ran") == "ran" else
            "**it is a run failure** - either the seed could not be sent (the facility or the server's state), no execution "
            "drove the path, or the dmesg could not be judged. The verdict is 'not reproduced' and the reason is "
            "a run failure" + (f" (the runner's reason: {_SETUP_FAIL})" if _SETUP_FAIL else "")),
    }[verdict],
    "input_induced_unresponsive": ({
        "observed": True,
        "hang_probe": os.environ.get("INPUT_UNRESP_FILE") or None,
        "why": "the trigger stopped responding, then the control answered after a clean recycle",
    } if os.environ.get("INPUT_UNRESP") == "1" else None),
    "executions": {"run": int(nrun), "skipped_static_check": int(nskip),
                   "runner_failed": int(nfail), "drove_path": int(os.environ.get("NDROVE", "0")),
                   "oracle_failed": int(os.environ.get("NORACLE", "0")),
                   "repeats": int(os.environ.get("NEXEC") or nrun),
                   "seconds": int(os.environ.get("FUZZ_S") or 0),
                   "hit_at": hit if hit >= 0 else None},
    "report_counts": {"target": int(rt), "in_scope": int(rs), "out_of_scope": int(ro)},
    "sanitizer": {"applied": os.environ.get("TUNED") or "",
                  "wanted": os.environ.get("KTUNE") or "",
                  "not_applied": (os.environ.get("TUNE_FAIL") or "").split(),
                  "cmdline_extra": os.environ.get("KCMDLINE") or "",
                  "rebooted_before": os.environ.get("REBOOT_BEFORE", "1") == "1"},
    "assert_judged": _ajudged,
    "assert_reports_why": "it is the bin for the reports of **all** the AFILE oracles (assert · probe · leak · log). "
                          "For the kind, see each entry's `oracle_kind`.",
    "assert_reports": [r for r in _ajudged if r.get("verdict") == "reported"],
    "assert_contradicted": [r for r in _ajudged
                            if r.get("verdict") == "control_contradicts"],
    "target_reports": reports("target"),
    "in_scope_reports": reports("in_scope"),
    "out_of_scope_reports": reports("out_of_scope"),
    "background_reports": reports("background"),
    "baseline_dmesg": base,
    "dmesg_all": dm,
    "class_files": sorted(set(CLASS_FILES)),
    "fixture_reports": FIXTURE_REPORTS,
    "overlap_reports": OVERLAP,
    "baseline_polluted": int(os.environ.get("BASELINE_POLLUTED") or 0),
    "harness_source": os.environ.get("HARNESS_SOURCE") or "current",
    "run": prov(),
    "_stamp": stamp4(sys.argv[17] if len(sys.argv) > 17 else None),
}
_ls = P(f"{res[:-5]}.leakslab.json")
if _ls.is_file():
    try:
        d["leak_slab"] = json.loads(_ls.read_text())
    except Exception:
        d["leak_slab"] = {"verdict": "unjudged", "why": "could not read the file"}
    if d["leak_slab"].get("verdict") == "reported":
        d["indeterminate_reports"] = (d.get("indeterminate_reports") or []) + [{
            "oracle_kind": "leak",
            "source": "slab",
            "head": "the slab objects grew with every repeat (separately from kmemleak)",
            "caches": d["leak_slab"].get("hit"),
            "runs": d["leak_slab"].get("runs"),
            "why": d["leak_slab"].get("_why"),
            "indeterminate_why": "slab growth is supporting evidence until its cache matches the card/oracle allocation or a target kmemleak object"}]

def oracle_runs():
    runs = {"kinds": [], "_why":
            "**how many times each kind worked**. If `fired_any` is false, the "
            "'not reproduced' of this pair is not a refutation - the oracle did not run once "
            ". The material: <execution>/probe.*.json · <execution>/leak.json · "
            "dmesg/*.obs.json · the verdict rows of AFILE"}
    mroot = os.environ.get("MUTROOT") or ""
    dirs = sorted(glob.glob(mroot + "*/[0-9]*")) if mroot else []
    if os.environ.get("HAS_PROBE") == "1":
        runs["kinds"].append("probe")
        pr = {"judged": 0, "violated": 0, "satisfied": 0, "unjudged": 0,
              "attached": 0, "control_judged": 0, "control_satisfied": 0,
              "values_read": 0, "predicates": []}
        for _md in dirs:
            for who in ("trigger", "control"):
                q = P(_md) / f"probe.{who}.json"
                if not q.is_file():
                    continue
                try:
                    x = json.loads(q.read_text())
                except Exception:
                    continue
                v = x.get("verdict")
                if who == "trigger":
                    pr["judged"] += 1
                    pr[v if v in ("violated", "satisfied") else "unjudged"] += 1
                    for o in (x.get("oracles") or []):
                        pr["attached"] += 1 if o.get("attach") else 0
                        if o.get("predicate") and o["predicate"] not in pr["predicates"]:
                            pr["predicates"].append(o["predicate"])
                else:
                    pr["control_judged"] += 1
                    pr["control_satisfied"] += 1 if v == "satisfied" else 0
        obs = glob.glob(os.path.join(os.environ.get("OBSDIR") or ".",
                                     f"{cid}.{kern}.*.trigger.obs.json"))
        for q in obs:
            try:
                x = json.loads(P(q).read_text())
            except Exception:
                continue
            if any(x.get("probes") or {}):
                pr["values_read"] += 1
        pr["predicates"] = pr["predicates"][:4]
        runs["probe"] = pr
    if os.environ.get("HAS_LEAK") == "1":
        runs["kinds"].append("leak")
        lk = {"scans": 0, "scan_ran": 0, "objects_seen": 0, "reported": 0,
              "baseline_objects": 0, "control_compared": 0}
        for _md in dirs:
            q = P(_md) / "leak.json"
            if not q.is_file():
                continue
            try:
                x = json.loads(q.read_text())
            except Exception:
                continue
            c = x.get("counts") or {}
            lk["scans"] += 1
            if ("scan1" in c) and ("scan2" in c):
                lk["scan_ran"] += 1
            lk["objects_seen"] += int(c.get("scan2") or 0)
            lk["baseline_objects"] += int(c.get("baseline") or 0)
            lk["reported"] += int(c.get("reported") or 0)
            if x.get("verdict") in ("violated", "reported"):
                lk["control_compared"] += 1
        runs["leak"] = lk
    if os.environ.get("HAS_ASSERT") == "1":
        runs["kinds"].append("assert")
        runs["assert"] = {
            "compared": len(_ajudged),
            "reported": len([r for r in _ajudged if r.get("verdict") == "reported"]),
            "control_contradicted": len([r for r in _ajudged
                                         if r.get("verdict") == "control_contradicts"]),
            "unjudged": len([r for r in _ajudged
                             if r.get("verdict") not in ("reported",
                                                         "control_contradicts")])}
    if os.environ.get("HAS_LOG") == "1":
        runs["kinds"].append("log")
        runs["log"] = {"judged": len([r for r in _ajudged
                                      if r.get("oracle_kind") == "log"])}
    fired = {
        "probe": (runs.get("probe") or {}).get("judged", 0) > 0,
        "leak": (runs.get("leak") or {}).get("scan_ran", 0) > 0,
        "assert": (runs.get("assert") or {}).get("compared", 0) > 0,
        "log": (runs.get("log") or {}).get("judged", 0) > 0,
    }
    runs["fired"] = {k: v for k, v in fired.items() if k in runs["kinds"]}
    runs["fired_any"] = any(runs["fired"].values()) if runs["kinds"] else None
    missed = []
    for k, v in runs["fired"].items():
        if not v:
            missed.append(f"{k}: there is no record of it firing")
    if os.environ.get("LEAK_SLAB_SKIPPED"):
        missed.append("leak(slab): " + os.environ["LEAK_SLAB_SKIPPED"])
    _lsv = (d.get("leak_slab") or {}).get("verdict")
    if _lsv == "measure_failed":
        missed.append("leak(slab): the measurement failed - "
                      + str((d.get("leak_slab") or {}).get("_why"))[:120])
    runs["not_measured"] = missed
    runs["all_measured"] = not missed
    return runs


d["oracle_runs"] = oracle_runs()
if (d["oracle_runs"]["kinds"] and d["oracle_runs"]["fired_any"] is False
        and d["verdict"] not in ("reported", "oracle_hit", "crashed")):
    d["verdict"] = "unjudged"
    d["run_state"] = "oracle did not fire"
    d["verdict_why"] = (
        "**the oracle did not work once**: "
        + " · ".join(f"{k}={'fired' if v else 'did not fire'}"
                     for k, v in d["oracle_runs"]["fired"].items())
        + ". The 'not reproduced' of this pair is not a refutation - fix the reason and measure again. "
          "The basis is `oracle_runs`.")
elif (d["oracle_runs"].get("not_measured")
        and d["verdict"] not in ("reported", "oracle_hit", "crashed")):
    d["verdict"] = "unjudged"
    d["run_state"] = "oracle did not fire"
    d["verdict_why"] = (
        "**among the declared oracles there is one that could not be measured**: "
        + " · ".join(d["oracle_runs"]["not_measured"])
        + ". Even with the rest saying 'it did not fire', the 'not reproduced' of this pair is not a refutation - "
          "fix the oracle that is missing and measure again.")

_cc = P(f"{res[:-5]}.crash.json")
if _cc.is_file():
    try:
        d["crash_confirm"] = json.loads(_cc.read_text())
    except Exception:
        d["crash_confirm"] = {"verdict": "unjudged", "why": "could not read the confirmation file"}
    _cv = d["crash_confirm"].get("verdict")
    if _cv == "reported":
        d["verdict"] = "reported"
        d["target_reports"] = (d.get("target_reports") or []) + [{
            "oracle_kind": "crash",
            "head": "the server died (it repeated under the trigger only)",
            "runs": d["crash_confirm"].get("runs"),
            "console_first": d["crash_confirm"].get("console_first"),
            "evidence": d["crash_confirm"].get("evidence"),
            "why": d["crash_confirm"].get("_why")}]
        d["report_counts"]["target"] = int(d["report_counts"]["target"]) + 1
        d["verdict_why"] = ("**the server died - confirmed by machine**. In a new lab it died only "
                            "when the same seed request was repeated, and the control request "
                            "stayed alive every time. The basis is in `crash_confirm` and the tail of the serial "
                            "console.")
    elif _cv == "lab_unstable":
        d["verdict_why"] = ("it died under the control request too - **it is not a result "
                            "of this candidate.** The lab is unstable. The facility has to be fixed and it has to be "
                            "measured again.")
    elif _cv in ("not_reproduced", "unjudged"):
        _cr = (d["crash_confirm"].get("runs") or {})
        _cseq = (d["crash_confirm"].get("sequence") or {})
        d["verdict_why"] = (
            "**the server died but it did not repeat**. In a new lab the same "
            f"seed request was sent {_cr.get('trigger', '?')} times and it died "
            f"{_cr.get('trigger_deaths', 0)} times"
            + (f", and in the replay that sent variants 1..{_cseq.get('length')} one after another it "
               + ("died" if _cseq.get("trigger_died") else "did not die")
               if _cseq.get("ran") else "")
            + ". This pair's result is **an unconfirmed death** - it is not counted as 'a target "
              "report of the crash oracle', nor is it declared lab instability. A person looks at it.")
_keep = os.environ.get("STAMP_KEEP") or ""
if _keep:
    try:
        _kd = json.loads(_keep)
    except ValueError:
        _kd = {}
    _was = {k: d["_stamp"].get(k) for k in _kd}
    d["_stamp"].update({k: v for k, v in _kd.items() if v is not None})
    d["_stamp"]["stamp_kept"] = sorted(_kd)
    d["_stamp"]["stamp_kept_why"] = (
        "**this verdict was written again, and the measurement stamp is that measurement's**. "
        f"Overwriting it with the present values would make {sorted(_kd)} false. The present values at the time of "
        f"rewriting were { {k: v for k, v in _was.items() if v != _kd.get(k)} }.")
if d["_stamp"].get("mismatch"):
    print(f"    !! the stamp of the input harness differs from the current code: {d['_stamp']['mismatch']} - "
          f"a harness made with another S2 was shaken")
if hit >= 0:
    d["repro"] = {
        "variant": hit,
        "what": json.loads(P(f"{mut}/{hit}/what.json").read_text())["what"],
        "harness": json.loads(P(f"{mut}/{hit}/harness.json").read_text()),
        "seed": json.loads(P(f"{mut}/{hit}/seed.json").read_text()),
    }
_t = P(f"{res}.tmp")
_H0 = sys.argv[17] if len(sys.argv) > 17 else ""
try:
    _HAR = json.loads(P(_H0).read_text()) if _H0 else {}
except (OSError, ValueError):
    _HAR = {}
_RT = [t for t in (_HAR.get("reach_targets") or []) if isinstance(t, dict)]
_TFN = {t.get("fn") for t in _RT if t.get("fn")}
_TFILE = {t.get("file") for t in _RT if t.get("file")}
_KNFSD = ("fs/lockd/", "fs/nfsd/", "net/sunrpc/", "fs/nfs_common/", "fs/dlm/")
_SCOPE_CACHE = []


def _defect_classes():
    try:
        sys.path.insert(0, f"{os.environ.get('S4', '')}/bin")
        import oracle as _o3
        return tuple(_o3.DEFECT_CLASSES)
    except Exception:
        return ()


def _scope_map():
    if not _SCOPE_CACHE:
        m = {}
        try:
            sys.path.insert(0, f"{os.environ.get('S4', '')}/bin")
            import oracle as _o2
            m = _o2.in_scope_fns()
        except Exception:
            m = {}
        _SCOPE_CACHE.append(m)
    return _SCOPE_CACHE[0]


_ALLOC = ("kmemleak_alloc", "__kmalloc", "kmalloc", "kmem_cache_alloc",
          "slab_post_alloc_hook", "kvmalloc_node", "krealloc", "__kvmalloc")


def _leak_head(o):
    for f in (o.get("frames") or []):
        if not any(str(f).startswith(a) for a in _ALLOC):
            return f"LEAK: kmemleak object {o.get('size')}B in {f}"
    return f"LEAK: kmemleak object {o.get('size')}B"


def _anchor(o):
    fns, files, caches = [], [], []
    at = str(o.get("attach") or "")
    if ":" in at:
        _k, _v = at.split(":", 1)
        if _k.startswith("kprobe") or _k.startswith("kretprobe"):
            fns.append(_v.split("+")[0])
        else:
            caches.append(_v)
    for _m in re.finditer(r"([a-z0-9_]+(?:/[a-z0-9_]+)*\.[ch]):[0-9]+",
                          json.dumps(o, ensure_ascii=False)):
        if _m.group(1) not in files:
            files.append(_m.group(1))
    return fns, files, caches


def _where(fns, files):
    for f in fns:
        if f in _TFN:
            return "target", f"the probe point {f} is the target function", "target function"
    for f in files:
        if f in _TFILE:
            return ("target", f"the {f} the oracle points at is the file of the target function",
                    "target file")
    _sc = _scope_map()
    for f in fns:
        if f in _sc:
            return "in_scope", f"{f} is inside the S0 scope but is not the target function", None
    for f in files:
        if str(f).startswith(_KNFSD):
            return ("in_scope",
                    f"{f} is inside the S0 scope but is not the file of the target function", None)
    return "out_of_scope", ("the place the oracle points at is neither the target nor in scope"
                            if (fns or files) else
                            "could not find the place the oracle points at in the record"), None


def _ctl(rec):
    c = rec.get("control") or {}
    ors = c.get("oracles") if isinstance(c, dict) else None
    if isinstance(ors, list) and ors:
        return (len([o for o in ors if o.get("verdict") == "satisfied"]), len(ors))
    if isinstance(c, dict) and c.get("verdict"):
        return (1 if c.get("verdict") == "satisfied" else 0, 1)
    return (0, 0)


_LKR = (d.get("oracle_runs") or {}).get("leak") or {}
_afile_new = {"target": 0, "in_scope": 0, "out_of_scope": 0}
_afile_seen = set()
for _r in _ajudged:
    if _r.get("verdict") != "reported":
        continue
    _ok = _r.get("oracle_kind") or "assert"
    _tg = _r.get("trigger") or {}
    _cn, _cm = _ctl(_r)
    if _ok == "leak":
        for _o in (_tg.get("reports") or []):
            _key = (_ok, _o.get("key"), _r.get("n"), _r.get("trial"))
            if _key in _afile_seen:
                continue
            _afile_seen.add(_key)
            _kind = ("target" if _o.get("target_hit") else
                     "in_scope" if _o.get("scope_hit") else "out_of_scope")
            d.setdefault(f"{_kind}_reports", []).append({
                "oracle_kind": "leak", "head": _leak_head(_o),
                "key": _o.get("key"), "size": _o.get("size"),
                "frames": _o.get("frames"),
                "target_hit": _o.get("target_hit"), "scope_hit": _o.get("scope_hit"),
                "grade": "target function" if _o.get("target_hit") else None,
                "execution": _r.get("n"), "trial": _r.get("trial"),
                "in_both_scans": _o.get("in_both"), "in_baseline": _o.get("baseline"),
                "baseline_objects": _LKR.get("baseline_objects"),
                "control_compared": _LKR.get("control_compared"),
                "why": _o.get("why"),
                "_why": "**it is a leak kmemleak counted** (not a sanitizer report). It is an object that "
                        "was in the final scan (which confirms suspects with two internal passes), "
                        "was not in the baseline, and the strand was told "
                        "by the **allocation stack**.",
            })
            _afile_new[_kind] += 1
        continue
    _ors = _tg.get("oracles") if isinstance(_tg.get("oracles"), list) else [_tg]
    for _i, _o in enumerate(_ors or []):
        if not isinstance(_o, dict):
            continue
        if (_o.get("verdict") or "violated") != "violated":
            continue
        _key = (_ok, _r.get("n"), _r.get("trial"), _i)
        if _key in _afile_seen:
            continue
        _afile_seen.add(_key)
        _fns, _files, _caches = _anchor(_o)
        _kind, _wwhy, _grade = _where(_fns, _files)
        _head = (f"{_ok.upper()}: {_o.get('predicate') or _o.get('field') or '?'}"
                 + (f" @ {_o.get('attach')}" if _o.get("attach") else "")
                 + (f" @ step {_o.get('step')}" if _o.get("step") is not None else ""))
        d.setdefault(f"{_kind}_reports", []).append({
            "oracle_kind": _ok, "head": _head,
            "predicate": _o.get("predicate"), "field": _o.get("field"),
            "spec": _o.get("spec"), "attach": _o.get("attach"),
            "step": _o.get("step"), "lhs": _o.get("lhs"), "rhs": _o.get("rhs"),
            "violations": _o.get("violations"), "violated_why": _o.get("why"),
            "anchor_fns": _fns, "anchor_files": _files, "anchor_caches": _caches,
            "scope_why": _wwhy, "grade": _grade,
            "execution": _r.get("n"), "trial": _r.get("trial"),
            "control_satisfied": f"{_cn}/{_cm}",
            "_why": "**it is a report a machine computed an expression for** (not a sanitizer report). "
                    "There is no allocation stack, so the strand was told by **the place the oracle "
                    "points at** - that basis is in `scope_why`.",
        })
        _afile_new[_kind] += 1
if any(_afile_new.values()):
    d["afile_reports_added"] = _afile_new

_pending_slab = [r for r in (d.get("indeterminate_reports") or [])
                 if r.get("oracle_kind") == "leak" and r.get("source") == "slab"]
for _sr in _pending_slab:
    _matched, _cache_why = _s4_oracle.slab_target_match(
        _sr, d.get("target_reports") or [])
    if not _matched:
        continue
    _sr["caches"] = _matched
    _sr["cache_match"] = _cache_why
    _sr.pop("indeterminate_why", None)
    d["indeterminate_reports"].remove(_sr)
    d.setdefault("target_reports", []).append(_sr)
d["report_counts"]["target"] = len(d.get("target_reports") or [])
d["report_counts"]["indeterminate"] = len(d.get("indeterminate_reports") or [])

_oracles = _HAR.get("oracle") or []
_oracles = _oracles if isinstance(_oracles, list) else [_oracles]
_ospec = " ".join(str(o.get("spec") or "") for o in _oracles if isinstance(o, dict))
_oatt = next((str(o.get("attach") or "") for o in _oracles
              if isinstance(o, dict) and o.get("attach")), "")
for _tr in (d.get("target_reports") or []):
    if _tr.get("grade") or _tr.get("frames") or _tr.get("oracle_kind") != "leak":
        continue
    _f2, _fl2, _c2 = _anchor({"spec": _ospec, "attach": _oatt})
    _k2, _w2, _g2 = _where(_f2, _fl2)
    _tr["grade"] = _g2
    _tr["scope_why"] = _w2 + " (a leak that fired on a slab count - with no allocation stack, the harness's "
    _tr["scope_why"] += "it was told by the place the leak oracle points at)"
    _tr["anchor_files"] = _fl2

_lkun = os.environ.get("LEAK_UNVERIFIED") or ""
if _lkun:
    def _is_kml(r):
        return r.get("oracle_kind") == "leak" and r.get("source") != "slab"

    _keep = [r for r in (d.get("target_reports") or []) if not _is_kml(r)]
    _drop = [r for r in (d.get("target_reports") or []) if _is_kml(r)]
    if _drop:
        d["target_reports"] = _keep
        d["unverified_oracle_reports"] = _drop
        d["unverified_oracle_why"] = (
            f"**the leak oracle was not validated** ({_lkun[:150]}). It requires a positive "
            f"control of 3/3 and no traffic of 0/3 - until then these {len(_drop)} are not "
            "counted as verdicts. They were not thrown away.")
        if not _keep:
            d["run_state"] = "oracle not validated"

_ntarget = len(d.get("target_reports") or [])
if d.get("verdict") in ("reported", "oracle_hit"):
    if _ntarget:
        d["verdict"] = "reported"
    else:
        d["verdict"] = "not_reproduced"
        d["verdict_downgraded"] = {
            "from": "reported", "to": "not_reproduced",
            "why": ("**there is no target report** in the classified list. Where the oracle broke, it is "
                    f"{len(d.get('in_scope_reports') or [])} in scope and "
                    f"{len(d.get('out_of_scope_reports') or [])} out of scope. By the same rule as a "
                    "sanitizer, if it is not a result of the target function it is not reported "
                    ". The reports themselves were not thrown away"
                    "they are still in `in_scope_reports` and `out_of_scope_reports`."),
        }
verdict = d["verdict"]

if d.get("verdict") == "reported" and \
        (d.get("crash_confirm") or {}).get("verdict") != "reported":
    _parts = []
    _san = len([r for r in (d.get("target_reports") or [])
                if not r.get("oracle_kind")])
    if _san:
        _parts.append(f"**{_san} sanitizer target reports** - the target function is on the stack")
    _lk = (d.get("oracle_runs") or {}).get("leak") or {}
    _nlk = len([r for r in (d.get("target_reports") or [])
                if r.get("oracle_kind") == "leak"])
    if _nlk:
        _parts.append(
            f"**{_nlk} kmemleak leaks** - they remain in the final scan and the allocation stack goes through the target "
            f"function (baseline objects {_lk.get('baseline_objects', 0)} · "
            f"seed executions compared with the control {_lk.get('control_compared', 0)})")
    if any(r.get("source") == "slab" for r in (d.get("target_reports") or [])):
        _parts.append("**the slab object count grew** - see the `leak_slab` field (it is a basis separate "
                      "from kmemleak)")
    for _k2, _nm in (("probe", "probe"), ("assert", "response assertion"), ("log", "log")):
        _hits = [r for r in (d.get("target_reports") or [])
                 if r.get("oracle_kind") == _k2]
        if _hits:
            _h1 = _hits[0]
            _parts.append(
                f"**{len(_hits)} {_nm} oracle violations** - the condition "
                f"`{_h1.get('predicate') or _h1.get('field')}` broke and the control "
                f"satisfied it {_h1.get('control_satisfied')} ({_h1.get('scope_why')})")
    if _parts:
        d["verdict_why"] = (" · ".join(_parts)
                            + ". **Whether it is a vulnerability is for a person to say.** Which oracle the basis "
                              "belongs to is what this line says.")
    else:
        d["verdict_why"] = (
            "**it is reported but the basis could not be found in the record.** There is neither a sanitizer report "
            "nor an AFILE oracle row - this verdict has to be checked by a person.")
elif d.get("verdict_downgraded"):
    d["verdict_why"] = (
        "the oracle broke but **that place is not the target** - "
        + str(d["verdict_downgraded"]["why"]))

_DC = _defect_classes()
_lab = [dict(r, source="fixture_zone") for r in FIXTURE_REPORTS
        if r.get("kind") in ("target", "in_scope")
        and (not _DC or r.get("report_class") in _DC)]
_bpf = P(f"{out}/fuzz/dmesg/{cid}.{kern}.baseline.class.json")
if _bpf.is_file():
    try:
        _bpd = json.loads(_bpf.read_text()) or {}
    except (OSError, ValueError):
        _bpd = {}
    _sc0 = _scope_map()
    for _r in (_bpd.get("reports") or []):
        if _DC and _r.get("report_class") not in _DC:
            continue
        _ins = [f for f in (_r.get("frames") or []) if f in _sc0]
        if not _ins and not _r.get("scope_hit") and not _r.get("target_hit"):
            continue
        _lab.append({"source": "baseline", "kind": _r.get("kind"),
                     "head": _r.get("head"), "frames": _r.get("frames"),
                     "zone": None, "report_class": _r.get("report_class"),
                     "scope_fns": _ins[:6],
                     "_why": "**it is an in-scope defect report that fired in the baseline** - it is before the harness "
                             "sent one byte, so it is not this pair's target. "
                             "Still, on a clean image the lab (the fixtures, the boot, nfsdcld) "
                             "woke an in-scope defect, so it is not buried as background "
                             "."})
if _lab:
    d["lab_in_scope_reports"] = _lab
    _src = {}
    for _r in _lab:
        _src[_r.get("source")] = _src.get(_r.get("source"), 0) + 1
    d["lab_in_scope_why"] = (
        f"**{len(_lab)} in-scope reports the lab produced** - per place "
        + " · ".join(f"{'the baseline dmesg' if k == 'baseline' else 'the fixture window'} {v}"
                     for k, v in sorted(_src.items()))
        + ". They fired **before** the harness sent its first request, so they are not this pair's target "
          "report. Still, they are **defect reports inside the S0 scope**, so they are not buried as background "
          "- RESULT sends them to `recheck_bundles.jsonl`. The strand: "
        + " · ".join(sorted({str(r.get("report_class")) for r in _lab})))
if not _DC:
    d["lab_in_scope_why"] = ("the defect-strand list (DEFECT_CLASSES) could not be read, so every in-scope "
                             "report of the fixture window was raised")

_cfp = P(f"{out}/fuzz/{cid}.{kern}.afile_confirm.json")
_afile_kinds = sorted({r.get("oracle_kind") for r in _ajudged
                       if r.get("verdict") == "reported" and r.get("oracle_kind")})
if _afile_kinds:
    try:
        d["afile_confirm"] = json.loads(_cfp.read_text()) if _cfp.is_file() else {
            "verdict": "not confirmed",
            "why": "there is no confirming-run record - the reproduction and the control were not run "
                   "on a new overlay",
        }
    except ValueError:
        d["afile_confirm"] = {"verdict": "not confirmed",
                              "why": f"could not read the confirmation record ({_cfp})"}
    d["afile_confirm"]["oracle_kinds_reported"] = _afile_kinds
    d["afile_confirm"]["grades"] = sorted({
        str(r.get("grade")) for r in (d.get("target_reports") or [])
        if r.get("oracle_kind") and r.get("grade")})

_rc_run = dict(d.get("report_counts") or {})
_rc_lst = {"target": len(d.get("target_reports") or []),
           "in_scope": len(d.get("in_scope_reports") or []),
           "out_of_scope": len(d.get("out_of_scope_reports") or [])}
if _rc_lst != _rc_run:
    d["report_counts_runtime"] = _rc_run
    d["report_counts_why"] = (
        "**the counts were counted again from the lists**. The value the shell counted is "
        f"{_rc_run} and the length of the list is {_rc_lst}. The list was read from the classification files on "
        "disk, so that is the single source - the shell counter stays 0 for a seed execution whose "
        "classification JSON could not be read (`Argument list too long`).")
d["report_counts"] = _rc_lst

def _sig(r):
    h = re.sub(r"0x[0-9a-f]+", "0xX", str(r.get("head") or ""))
    h = re.sub(r"\b\d{3,}\b", "N", h)
    return h[:110]


_bgc, _bgf, _bgs = {}, {}, {}
for _r in (d.get("background_reports") or []):
    _k = _sig(_r)
    _bgc[_k] = _bgc.get(_k, 0) + 1
    _bgf.setdefault(_k, (_r.get("frames") or [None])[0])
    _bgs.setdefault(_k, bool(_r.get("scope_hit")))
d["background_signatures"] = {
    "total": len(d.get("background_reports") or []),
    "distinct": len(_bgc),
    "_why": "**a table that counts the background grouped by signature**. The head line with the addresses and "
            "large numbers removed is the signature. The originals are still in `background_reports` and the dmesg files - "
            "the table is for counting, not for throwing away. `in_scope` means there was an "
            "S0-scope function on that stack.",
    "top": [{"signature": _k, "count": _n, "first_frame": _bgf.get(_k),
             "in_scope": _bgs.get(_k, False)}
            for _k, _n in sorted(_bgc.items(), key=lambda x: -x[1])[:12]],
}
if OVERLAP:
    _bl = {}
    _bp = P(f"{out}/fuzz/dmesg/{cid}.{kern}.baseline.class.json")
    if _bp.is_file():
        try:
            for _r in (json.loads(_bp.read_text()).get("reports") or []):
                _k = re.sub(r"0x[0-9a-f]+", "0xX", str(_r.get("head") or ""))[:110]
                _bl[_k] = _bl.get(_k, 0) + 1
        except (OSError, ValueError):
            pass
    _ov, _nmut = {}, max(1, int(nrun))
    for _r in OVERLAP:
        _k = re.sub(r"0x[0-9a-f]+", "0xX", str(_r.get("head") or ""))[:110]
        _ov.setdefault(_k, {"signature": _k, "count": 0, "executions": set(),
                            "target_hit": _r.get("target_hit")})
        _ov[_k]["count"] += 1
        _ov[_k]["executions"].add(_r.get("execution"))
    d["overlap"] = {
        "_why": "**the background and the target overlap**. It is a report that was buried as background but hit the "
                "target function. It is **not raised automatically** as the pair's `reported` - it is counted only when "
                "the rate per execution is clearly higher than the baseline's. Otherwise it is "
                "'overlapping - awaiting a judgement' and a person looks at it.",
        "executions": _nmut,
        "signatures": [{
            "signature": v["signature"], "count": v["count"],
            "executions_hit": len(v["executions"]),
            "per_execution": round(v["count"] / _nmut, 3),
            "baseline_count": _bl.get(v["signature"], 0),
            "target_hit": v["target_hit"],
            "state": ("clearly more frequent under repeated seed executions - a candidate for a person to look at"
                      if _bl.get(v["signature"], 0) == 0
                      and len(v["executions"]) >= max(2, _nmut // 2)
                      else "overlapping - awaiting a judgement"),
        } for v in sorted(_ov.values(), key=lambda x: -x["count"])][:8],
    }
_note = os.environ.get("JUDGE_NOTE") or ""
if _note:
    d["judge_note"] = _note
    d["verdict_why"] = ((d.get("verdict_why") or "") + " " + _note).strip()
import oracle as _final_oracle
_bg_final = _final_oracle.frequent_heads(P(out), extra=[d])
d = _final_oracle.rejudge_result(
    d, _HAR, _bg_final, _final_oracle.in_scope_fns(),
    _final_oracle.kernel_prefixes(kern))
verdict = d["verdict"]
_t.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
os.replace(_t, res)
print(f"  → {res}")
_tri = int(os.environ.get("TRIALS", "1"))
print(f"    verdict={verdict}/{os.environ.get('RUN_STATE') or 'ran'}  {nrun} seed executions"
      + (f"x{_tri} trials = {os.environ.get('NEXEC')} runs" if _tri > 1 else "")
      + f"(dropped {nskip} · run failed {nfail}"
      f"· oracle failed {os.environ.get('NORACLE', '0')})  "
      f"reports target {rt} · in_scope {rs} · out_of_scope {ro}"
      f" · background {len(reports('background'))}"
      + (f"  assertion reports {len([r for r in _ajudged if r.get('verdict') == 'reported'])}"
         f" · control refuted {len([r for r in _ajudged if r.get('verdict') == 'control_contradicts'])}"
         if _ajudged else ""))
if _SETUP_FAIL:
    print(f"    !! stopped on a setup failure - {_SETUP_FAIL}")
    print(f"       this result is not a basis for 'it did not reproduce on {kern}'. Fix the facility and "
          f"run it again")
if int(rs):
    print(f"    (o) {rs} in_scope reports - not our candidate's target, but inside the S0 scope. "
          f"A person has to look at them")
PYVERDICT

VERDICT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["verdict"])' "$RES")

if [ "$VERDICT" = reported ] && [ ! -f "$GEN/harness/pinned/$cid.json" ]; then
  mkdir -p "$GEN/harness/pinned/seeds/$cid"
  cp "$H0" "$GEN/harness/pinned/$cid.json"
  [ -f "$SD0" ] && cp "$SD0" "$GEN/harness/pinned/seeds/$cid/0001.json"
  PIN_SPEC="$GEN/harness/pinned/$cid.spec.json" \
  python3 - "$H0" "$RES" "$RNG_SEED" "$HIT_N" "$KERNEL" <<'PY'
import json, os, pathlib, sys
h, res, seed, hit, kern = sys.argv[1:6]
try:
    H = json.loads(pathlib.Path(h).read_text())
except (OSError, ValueError):
    H = {}
o = H.get("oracle") or []
o = o if isinstance(o, list) else [o]
d = {"cand_id": H.get("cand_id"), "kernel": kern,
     "rng_seed": seed, "reported_execution": int(hit) if str(hit).lstrip("-").isdigit() else None,
     "verdict_file": pathlib.Path(res).name,
     "oracle": [{k: v for k, v in (x or {}).items()
                 if k in ("kind", "spec", "predicate", "control", "where",
                          "object", "mask", "point", "probe", "assert")}
                for x in o],
     "_why": "**it is the oracle specification that produced the report**. Even if a regeneration replaces it, "
             "a re-measurement uses the pinned harness and this random seed - so the execution that produced the "
             "report comes out under the same number again. To measure a sibling branch, PINNED_OFF=1."}
pathlib.Path(os.environ["PIN_SPEC"]).write_text(
    json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print(f"  pinned: wrote the oracle specification into {os.environ['PIN_SPEC']} "
      f"(kinds {[x.get('kind') for x in d['oracle']]} · execution {d['reported_execution']})")
PY
  echo "  pinned: put the harness that produced the report into harness/pinned/$cid.json - a regeneration does not overwrite it"
fi

case "$VERDICT" in
  reported|crashed)
    printf '1\n' > "$PREP/work/vm/pair-${LAB_WORKER_TAG:-$KERNEL}.keep" 2>/dev/null || true;;
esac
case "$VERDICT" in reported|crashed) exit 0;; *) exit 1;; esac
