#!/usr/bin/env bash
set -uo pipefail
S4="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
export PREP
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
S3="${S3:-$ROOT/3_LLM_Product_Testing}"
KERNEL="${KERNEL:-kasan}"
GUEST_LAB="${GUEST_LAB:-/home/p/lab}"
cid="${1:?the candidate id}"
n="${2:?the variant number}"
D="${3:?the working directory}"
H="${4:?the harness JSON}"
HUNG_WAIT="${HUNG_WAIT:-25}"
HANG_OK_S="${HANG_OK_S:-20}"
LAB_KERNEL="$KERNEL" LAB_KEY="${LAB_KEY:-$PREP/work/vm/lab_key}" . "$PREP/probes/labssh.sh"
srv() { srv_in "$@"; }
cli() { cli_in "$@"; }
mkdir -p "$D"

J="$D/hang.json"
alive=0; ctl=ok; ctl_s=-1; hits=""
if srv 'echo alive' </dev/null 2>/dev/null | grep -q alive; then
  alive=1
fi
if [ "$alive" = 0 ]; then
  python3 - "$J" <<'PY'
import json, sys
json.dump({"kind": "hang", "verdict": "unjudged",
           "why": "ssh does not reach it either - the server died or is rebooting. This is not "
                  "the hang oracle but the `crashed` side, and the liveness check of fuzz.sh "
                  "looks at it"},
          open(sys.argv[1], "w"), ensure_ascii=False)
PY
  echo "  hang: ssh does not reach it either - it is the crashed side"
  exit 3
fi

srv "sudo sysctl -q -w kernel.hung_task_timeout_secs=$((HUNG_WAIT > 10 ? HUNG_WAIT - 5 : 5)) kernel.hung_task_panic=0" </dev/null >/dev/null 2>&1 || true
echo "  hang: waking the watchdog - waiting ${HUNG_WAIT} s (hung_task, RCU stall)"
sleep "$HUNG_WAIT"

srv 'for p in $(pgrep -x nfsd) $(pgrep -x lockd) $(pgrep -f "[n]fsd4_callback"); do
       echo "=== pid $p $(cat /proc/$p/comm 2>/dev/null)";
       sudo cat /proc/$p/stack 2>/dev/null || echo "(could not read the stack)"; done' \
    </dev/null > "$D/hang.stacks.txt" 2>/dev/null || true
srv 'sudo bash -c "echo t > /proc/sysrq-trigger; echo l > /proc/sysrq-trigger"' \
    </dev/null >/dev/null 2>&1 || true
sleep 2
srv 'sudo dmesg --read-clear' </dev/null > "$D/hang.dmesg.txt" 2>/dev/null || true
hits=$(grep -cE 'hung_task|INFO: task .* blocked|soft lockup|hard LOCKUP|rcu[_:].*(stall|detected)|BUG: spinlock|sched: RT throttling' \
         "$D/hang.dmesg.txt" 2>/dev/null || true)
hits="${hits:-0}"

if python3 "$S2/bin/control_oracle.py" --control-seed "$H" "$D/seed.json" \
     "$D/hang.control.seed.json" >/dev/null 2>&1; then
  :
else
  cp "$D/seed.json" "$D/hang.control.seed.json" 2>/dev/null || true
fi
t0=$(date +%s)
recycled=0
if [ "${HANG_RECYCLE:-0}" = 1 ]; then
  echo "  hang: recycling the lab before the control"
  if bash "$PREP/vm/run-lab.sh" recycle "$KERNEL" > "$D/hang.recycle.log" 2>&1; then
    recycled=1
    LAB_JSON="${LAB_JSON:-$PREP/lab.json}" PREP="$PREP" \
      bash "$PREP/vm/fixture.sh" "$KERNEL" --check >> "$D/hang.recycle.log" 2>&1 \
      || ctl=failed
    if [ "$ctl" = ok ]; then
      cli "mkdir -p $GUEST_LAB/2/bin $GUEST_LAB/2/xdr $GUEST_LAB/2/out/xdr \
           $GUEST_LAB/2/harness $GUEST_LAB/2/seeds/$cid $GUEST_LAB/3/bin" \
        </dev/null || ctl=failed
      for f in bin/rpclib.py bin/xdr.py bin/seed.py bin/concurrency.py bin/lab.py xdr/field_roles.json; do
        [ "$ctl" = ok ] || break
        cli "cat > $GUEST_LAB/2/$f" < "$S2/$f" || ctl=failed
      done
      for f in "$S2"/out/xdr/*.json; do
        [ "$ctl" = ok ] || break
        cli "cat > $GUEST_LAB/2/out/xdr/$(basename "$f")" < "$f" || ctl=failed
      done
      [ "$ctl" != ok ] || cli "cat > $GUEST_LAB/lab.json" \
        < "${LAB_JSON:-$PREP/lab.json}" || ctl=failed
      [ "$ctl" != ok ] || cli "cat > $GUEST_LAB/3/bin/run_harness.py" \
        < "$S3/bin/run_harness.py" || ctl=failed
      [ "$ctl" != ok ] || cli "cat > $GUEST_LAB/2/harness/$cid.json" < "$H" \
        || ctl=failed
    fi
  else
    ctl=failed
  fi
fi
if [ "$ctl" = ok ] \
   && cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$D/hang.control.seed.json" \
   && cli "sudo rm -f /tmp/$cid.hangctl.json" </dev/null \
   && cli "sudo timeout $((HANG_OK_S + 10)) env S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
        python3 $GUEST_LAB/3/bin/run_harness.py \
        $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
        --out /tmp/$cid.hangctl.json" </dev/null >/dev/null 2>&1; then
  ctl_s=$(( $(date +%s) - t0 ))
  cli "cat /tmp/$cid.hangctl.json" </dev/null > "$D/hang.control.run.json" 2>/dev/null
else
  ctl_s=$(( $(date +%s) - t0 ))
  ctl=failed
fi

HITS="$hits" CTL="$ctl" CTL_S="$ctl_s" OKS="$HANG_OK_S" N="$n" RECYCLED="$recycled" \
python3 - "$J" "$D/hang.control.run.json" "$D/hang.stacks.txt" "$H" <<'PY'
import json, os, pathlib, re, sys
j, cr, st, h = (pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]),
                pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]))
hits = int(os.environ.get("HITS") or 0)
ctl_ok = os.environ.get("CTL") == "ok"
ctl_s = int(os.environ.get("CTL_S") or -1)
oks = int(os.environ.get("OKS") or 20)
stacks = st.read_text(errors="replace") if st.is_file() else ""
try:
    tgt = [str(x) for x in (json.loads(h.read_text()).get("reach_targets") or [])]
except Exception:
    tgt = []
in_stack = sorted({f for f in tgt if f and re.search(r"\b" + re.escape(f) + r"\b",
                                                     stacks)})
run = {}
if cr.is_file():
    try:
        run = json.loads(cr.read_text())
    except Exception:
        run = {}
ctl_ran = bool(run) and run.get("run") == "ok"
ctl_fast = ctl_ok and ctl_ran and 0 <= ctl_s <= oks
if not (ctl_ok and ctl_ran):
    v, why = ("unjudged",
              f"the control did not finish either (ctl={os.environ.get('CTL')} "
              f"run={run.get('run')!r} {ctl_s} s) - whether it is the trigger's doing or the lab's "
              f"cannot be told. **It is not counted as a report**")
elif not ctl_fast:
    v, why = ("unjudged",
              f"the control took {ctl_s} s (the limit is {oks} s) - it cannot be told apart from "
              f"a slow baseline")
elif hits or in_stack:
    v, why = ("reported",
              f"the server stopped on a correct call and the control answered in {ctl_s} s. "
              + (f"{hits} watchdog lines · " if hits else "")
              + (f"the target function {in_stack} is on the stopped stack"
                 if in_stack else "for the stopped stack see hang.stacks.txt below"))
else:
    v, why = ("violated",
              f"only the trigger stopped (the control answered in {ctl_s} s) - but there is no watchdog "
              f"line and no target function on the stopped stack. It is not counted as a report and is "
              f"only recorded (a person looks at it)")
json.dump({"kind": "hang", "verdict": v, "why": why,
           "n": int(os.environ.get("N") or 0),
           "watchdog_lines": hits, "target_in_stack": in_stack,
           "control": {"ran": ctl_ran, "seconds": ctl_s, "limit_s": oks},
           "recycled_before_control": os.environ.get("RECYCLED") == "1",
           "stacks_file": str(st), "dmesg_file": str(st.with_name("hang.dmesg.txt")),
           "_why": "no answer is **not the same as never having shaken it**. If the control "
                   "answers and only the trigger stops, that stop is the observation. If the control is "
                   "slow or cannot run, it is not told - no false verdict is given"},
          j.open("w"), ensure_ascii=False, indent=1)
print(f"  hang: {v} — {why[:160]}")
PY
exit 0
