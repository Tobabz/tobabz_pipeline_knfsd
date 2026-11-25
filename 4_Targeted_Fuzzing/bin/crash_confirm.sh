#!/usr/bin/env bash

CRASH_N="${CRASH_N:-3}"
CRASH_TAIL="${CRASH_TAIL:-400}"
CRASH_SEQ="${CRASH_SEQ:-1}"

cc_class() {
  local f="${1:-}" txt head
  [ -n "$f" ] && [ -s "$f" ] || { echo no_log; return 0; }
  txt="$(cat "$f" 2>/dev/null)"
  if printf '%s' "$txt" | grep -qaE 'Out of memory: Killed process|oom-kill:|invoked oom-killer|panic - not syncing: (Out of memory|System is deadlocked)'; then
    echo oom; return 0
  fi
  head="$(printf '%s' "$txt" | grep -aoE 'BUG:.*|Oops.*|general protection fault.*|Kernel panic.*|watchdog: BUG: soft lockup.*|rcu: INFO: rcu.*' | tail -1)"
  if [ -z "$head" ]; then
    if printf '%s' "$txt" | grep -qaE 'blk_update_request|EXT4-fs error|Buffer I/O error|No space left on device|virtio_blk|end_request: I/O error'; then
      echo lab_problem; return 0
    fi
    echo no_log; return 0
  fi
  local _cls
  _cls=$(printf '%s\n' "$txt" | PREP="$PREP" S2="$S2" python3 "$S4/bin/oracle.py" - \
      --cand "$cid" --harness "$H0" --kernel "$KERNEL" --json 2>/dev/null \
    | python3 -c '
import json, sys
try:
    c = (json.load(sys.stdin) or {}).get("counts") or {}
except Exception:
    print("unknown")
else:
    print("in_scope_oops" if (c.get("target") or c.get("in_scope")) else "out_of_scope")' \
    2>/dev/null | head -1 | tr -d '\r\n')
  printf '%s' "${_cls:-unknown}"
}

cc_console() {
  local tag="$1" src
  src="$PREP/work/vm/console-srv-${LAB_WORKER_TAG:-$KERNEL}.log"
  CC_LOG="$OUT/fuzz/dmesg/$cid.$KERNEL.crash.$tag.log"
  CC_LINE=""; CC_CLASS=no_log
  [ -f "$src" ] || return 0
  tail -n "$CRASH_TAIL" "$src" > "$CC_LOG" 2>/dev/null || true
  CC_LINE="$(grep -aoE 'BUG:.*|Oops.*|general protection fault.*|Kernel panic.*|RIP: [^ ]+|watchdog: BUG: soft lockup.*|rcu: INFO: rcu.*' "$CC_LOG" 2>/dev/null | tail -1 | tr -d '\r' | cut -c1-200)"
  CC_CLASS="$(cc_class "$CC_LOG")"
}

cc_seq() {
  local vd="$1" root last i
  root="$(dirname "$vd")"; last="$(basename "$vd")"
  SEQ_RAN=0; SEQ_T_DEAD=0; SEQ_C_DEAD=0
  SEQ_T_AT=""; SEQ_C_AT=""; SEQ_T_WHY=""; SEQ_C_WHY=""
  SEQ_T_CLASS=""; SEQ_C_CLASS=""
  case "$last" in ''|*[!0-9]*)
    echo "     !! could not read the variant number ($vd) - skipping the order replay"; return 2;;
  esac
  [ "$last" -ge 2 ] || {
    echo "     an order replay only means something with two or more variants (the variant that killed it is number $last)"
    return 2; }
  echo " the order replay - sending variants 1..$last **one after another in one lab** (the control is the same length)"
  cc_reboot || { echo "     !! the lab does not come back - stopping the order replay"; return 3; }
  for i in $(seq 1 "$last"); do
    [ -f "$root/$i/harness.json" ] && [ -f "$root/$i/seed.json" ] || continue
    SEQ_RAN=$((SEQ_RAN + 1))
    if ! cc_send "$root/$i/harness.json" "$root/$i/seed.json"; then
      SEQ_T_DEAD=1; SEQ_T_AT="$i"; SEQ_T_WHY="$CC_WHY"
      cc_console seqt; SEQ_T_CLASS="$CC_CLASS"
      printf '     the order trigger %s/%s  **it died** - %s [%s] %s\n' \
        "$i" "$last" "$CC_WHY" "$CC_CLASS" "${CC_LINE:0:100}"
      break
    fi
  done
  [ "$SEQ_T_DEAD" = 1 ] || printf '     the order trigger %s times  it is alive\n' "$SEQ_RAN"
  [ "$SEQ_RAN" -ge 1 ] || { echo "     !! there is no variant file - the order replay could not be done"; return 2; }
  cc_reboot || { echo "     !! the lab does not come back - stopping the order control"; return 3; }
  for i in $(seq 1 "$SEQ_RAN"); do
    if ! cc_send "$H0" "$SD0"; then
      SEQ_C_DEAD=1; SEQ_C_AT="$i"; SEQ_C_WHY="$CC_WHY"
      cc_console seqc; SEQ_C_CLASS="$CC_CLASS"
      printf '     the order control   %s/%s  **it died** - %s [%s]\n' \
        "$i" "$SEQ_RAN" "$CC_WHY" "$CC_CLASS"
      break
    fi
  done
  [ "$SEQ_C_DEAD" = 1 ] || printf '     the order control   %s times  it is alive\n' "$SEQ_RAN"
  return 0
}

cc_reboot() {
  bash "$PREP/vm/run-lab.sh" down "$KERNEL" >/dev/null 2>&1 || true
  bash "$PREP/vm/run-lab.sh" up "$KERNEL" 2>&1 | sed 's/^/      /'
  local b
  for _ in $(seq 30); do
    b=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
    [ -n "$b" ] && { BOOT0="$b"; return 0; }
    sleep 2
  done
  return 1
}

cc_send() {
  cli "cat > $GUEST_LAB/2/harness/$cid.json"    < "$1" >/dev/null 2>&1 || true
  cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$2" >/dev/null 2>&1 || true
  put_ok "$GUEST_LAB/2/harness/$cid.json"    "$1" >/dev/null 2>&1 || true
  put_ok "$GUEST_LAB/2/seeds/$cid/0001.json" "$2" >/dev/null 2>&1 || true
  cli "sudo rm -f /tmp/$cid.result.json" </dev/null >/dev/null 2>&1 || true
  cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
    python3 $GUEST_LAB/3/bin/run_harness.py \
    $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
    --out /tmp/$cid.result.json" </dev/null >/dev/null 2>&1
  CC_WHY=$(alive) || true
  [ -z "$CC_WHY" ]
}

confirm_crash() {
  local vd="$1" out="$OUT/fuzz/$cid.$KERNEL.crash.json"
  local th ts i tdead=0 cdead=0
  th="$vd/harness.json"; ts="$vd/seed.json"
  [ -f "$th" ] && [ -f "$ts" ] || {
    echo "  !! the variant that killed it is not in $vd - it cannot be confirmed"; return 2; }
  mkdir -p "$OUT/fuzz/dmesg"
  cc_console first
  local first="$CC_LINE" first_class="$CC_CLASS"
  echo "confirming 'the server died' by machine (the trigger ${CRASH_N} times · the control ${CRASH_N} times)"
  echo "     the console just before it died [$first_class]: ${first:0:140}"

  local -a tw=() cw=()
  local TCLS="" CCLS=""
  for i in $(seq 1 "$CRASH_N"); do
    cc_reboot || { echo "     !! the lab does not come back - stopping"; return 3; }
    if cc_send "$th" "$ts"; then
      printf '     the trigger %d/%d  it is alive\n' "$i" "$CRASH_N"
      tw+=("")
    else
      tdead=$((tdead + 1))
      cc_console "t$i"
      printf '     the trigger %d/%d  **it died** - %s [%s]\n' "$i" "$CRASH_N" "$CC_WHY" "$CC_CLASS"
      tw+=("[$CC_CLASS] $CC_WHY · $CC_LINE")
      TCLS="$TCLS $CC_CLASS"
    fi
  done
  for i in $(seq 1 "$CRASH_N"); do
    cc_reboot || { echo "     !! the lab does not come back - stopping"; return 3; }
    if cc_send "$H0" "$SD0"; then
      printf '     the control   %d/%d  it is alive\n' "$i" "$CRASH_N"
      cw+=("")
    else
      cdead=$((cdead + 1))
      cc_console "c$i"
      printf '     the control   %d/%d  **it died** - %s [%s]\n' "$i" "$CRASH_N" "$CC_WHY" "$CC_CLASS"
      cw+=("[$CC_CLASS] $CC_WHY · $CC_LINE")
      CCLS="$CCLS $CC_CLASS"
    fi
  done

  SEQ_RAN=0; SEQ_T_DEAD=0; SEQ_C_DEAD=0; SEQ_T_AT=""; SEQ_C_AT=""
  SEQ_T_WHY=""; SEQ_C_WHY=""; SEQ_T_CLASS=""; SEQ_C_CLASS=""; SEQ_DONE=0
  if [ "$CRASH_SEQ" = 1 ] && [ "$tdead" -lt 2 ] && [ "$cdead" = 0 ]; then
    if cc_seq "$vd"; then SEQ_DONE=1; fi
  fi

  CC_VERDICT=$(TD=$tdead CD=$cdead N=$CRASH_N \
    TCLS="$TCLS" CCLS="$CCLS" \
    SQ=$SEQ_DONE STD=$SEQ_T_DEAD SCD=$SEQ_C_DEAD python3 -c "
import os
t, c, n = int(os.environ['TD']), int(os.environ['CD']), int(os.environ['N'])
sq, std, scd = (int(os.environ[k]) for k in ('SQ', 'STD', 'SCD'))
cls = (os.environ.get('TCLS') or '').split()
if c or scd:
    print('lab_unstable')
elif cls and all(x in ('oom', 'lab_problem') for x in cls):
    print('lab_unstable')
elif t >= 2:
    print('reported')
elif sq and std:
    print('reported')
elif t == 1:
    print('unjudged')
else:
    print('not_reproduced')")
  CC_FIRST="$first" CC_VERDICT="$CC_VERDICT" CC_FIRST_CLASS="$first_class" \
  CC_TCLS="$TCLS" CC_CCLS="$CCLS" \
  CC_SEQ="$SEQ_DONE:$SEQ_RAN:$SEQ_T_DEAD:$SEQ_T_AT:$SEQ_T_CLASS:$SEQ_C_DEAD:$SEQ_C_AT:$SEQ_C_CLASS" \
  CC_SEQ_WHY="$SEQ_T_WHY|$SEQ_C_WHY" \
  python3 - "$out" "$cid" "$KERNEL" "$tdead" "$cdead" "$CRASH_N" \
    "$(printf '%s\n' "${tw[@]}")" "$(printf '%s\n' "${cw[@]}")" <<'PY'
import datetime, json, os, pathlib, sys
out, cid, kern, td, cd, n, tw, cw = sys.argv[1:9]
v = os.environ["CC_VERDICT"]
_sq = (os.environ.get("CC_SEQ") or "").split(":")
while len(_sq) < 8:
    _sq.append("")
_swhy = (os.environ.get("CC_SEQ_WHY") or "|").split("|")
_seq = {"ran": _sq[0] == "1", "length": int(_sq[1] or 0),
        "trigger_died": _sq[2] == "1", "trigger_died_at": _sq[3] or None,
        "trigger_class": _sq[4] or None,
        "control_died": _sq[5] == "1", "control_died_at": _sq[6] or None,
        "control_class": _sq[7] or None,
        "trigger_why": _swhy[0] or None,
        "control_why": (_swhy[1] if len(_swhy) > 1 else "") or None,
        "_why": "variants 1..n were sent one after another in one lab, and a control of the "
                "same length (the harness with no variant) was run. It only runs when one variant could not tell it."}
d = {"cand_id": cid, "kernel": kern, "at": datetime.datetime.now().astimezone().isoformat(),
     "oracle_kind": "crash", "verdict": v,
     "runs": {"trigger": int(n), "control": int(n),
              "trigger_deaths": int(td), "control_deaths": int(cd)},
     "console_first": os.environ.get("CC_FIRST") or None,
     "console_class_first": os.environ.get("CC_FIRST_CLASS") or None,
     "console_class": {"trigger": (os.environ.get("CC_TCLS") or "").split(),
                       "control": (os.environ.get("CC_CCLS") or "").split()},
     "sequence": _seq,
     "trigger_why": [x for x in tw.split("\n") if x.strip()],
     "control_why": [x for x in cw.split("\n") if x.strip()],
     "evidence": f"4_fuzz/dmesg/{cid}.{kern}.crash.*.log (the tail of the serial console)",
     "_why": {
       "reported": ("**it died only in the order replay** - it did not repeat with one "
                    "variant and died in the lab where variants 1..n were sent one after another. The control of the "
                    "same length stayed alive. It is a candidate whose condition is the order."
                    if (int(td) < 2 and _seq["trigger_died"]) else
                    "**it died repeatedly under the trigger only** (twice or more) - it is a target report of the "
                    "crash oracle. The control (the same harness with no variant) stayed alive every time."),
       "lab_unstable": ("**every death was an OOM or a facility error** - the console says so. "
                        "It is not counted as a result of the candidate."
                        if (os.environ.get("CC_TCLS") or "").split()
                        and all(x in ("oom", "lab_problem")
                                for x in (os.environ.get("CC_TCLS") or "").split())
                        else "**it died under the control too** - it is not a result of this candidate. The lab "
                             "is unstable. The facility has to be fixed and it has to be measured again."),
       "unjudged": "it died only once - it did not repeat. A person looks at it.",
       "not_reproduced": ("in a new lab it died neither with the same variant nor **with variants 1..n "
                          "sent one after another**."
                          if _seq["ran"] else
                          "it did not die again with the same variant in a new lab."),
     }[v],
     "_how": f"in a newly brought-up lab the variant that was kept was sent {n} times and the control of the "
             f"same harness {n} times. The lab was brought up again before each one (so a death does not "
             f"mix into the next). The kernel log from just before the death was taken from the serial console file - dmesg "
             f"cannot be read after a death. pstore (ramoops) needs a reserved area on the "
             f"cmdline, and changing the cmdline changes lab_version, which makes every verdict "
             f"an old verdict - so it was not turned on."}
p = pathlib.Path(out)
p.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print(f"  → {out}")
print(f"    the crash confirmation: {v}  (the trigger died {td}/{n} · the control died {cd}/{n}"
      + (f" · order {_seq['length']} times: the trigger "
         + ("died@" + str(_seq["trigger_died_at"]) if _seq["trigger_died"] else "survived")
         + " / the control "
         + ("died@" + str(_seq["control_died_at"]) if _seq["control_died"] else "survived")
         if _seq["ran"] else "") + ")")
PY
  case "$CC_VERDICT" in reported) return 0;; *) return 1;; esac
}
