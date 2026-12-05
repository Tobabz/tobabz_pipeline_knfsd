#!/usr/bin/env bash

LEAK_N1="${LEAK_N1:-4}"
LEAK_N2="${LEAK_N2:-12}"
LEAK_NOISE="${LEAK_NOISE:-2}"
LEAK_SEND_TOL="${LEAK_SEND_TOL:-1}"

ls_read() {
  srv "sudo sh -c 'set -- /sys/kernel/slab/*/shrink; [ -e \"\$1\" ] || exit 1; for f; do echo 1 > \"\$f\" || exit 1; done' && sudo cat /proc/slabinfo" \
    </dev/null 2>/dev/null > "$1"
  [ -s "$1" ] || return 1
  grep -q '^slabinfo' "$1" || return 1
}

ls_drop() {
  srv 'sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null; sleep 1' \
    </dev/null >/dev/null 2>&1
}

ls_unjudged() {
  local out="$1" why="$2"
  LS_WHY="$why" python3 - "$out" "$cid" "$KERNEL" <<'PY'
import datetime, json, os, pathlib, sys
out, cid, kernel = sys.argv[1:4]
pathlib.Path(out).write_text(json.dumps({
    "cand_id": cid, "kernel": kernel, "oracle_kind": "leak",
    "how": "slab_count", "at": datetime.datetime.now().astimezone().isoformat(),
    "verdict": "unjudged", "hit": [],
    "control_def": {"status": "unusable", "why": os.environ["LS_WHY"]},
    "_why": "the declared control could not be generated or did not complete with run=ok; "
            "slab growth is not judged without a valid control",
}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
PY
  echo "  → $out"
  echo "    the slab leak verdict: unjudged ($why)"
}

ls_runs() {
  local i rc=0 sent=0 rec record_out="${4:-}"
  cli "cat > $GUEST_LAB/2/harness/$cid.json"    < "$1" >/dev/null 2>&1 || return 1
  cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$2" >/dev/null 2>&1 || return 1
  for i in $(seq 1 "$3"); do
    if cli "sudo rm -f /tmp/$cid.leakslab.json; \
      sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
      python3 $GUEST_LAB/3/bin/run_harness.py \
      $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
      --out /tmp/$cid.leakslab.json" </dev/null >/dev/null 2>&1; then
      rec=$(cli "cat /tmp/$cid.leakslab.json" </dev/null 2>/dev/null)
      [ -z "$record_out" ] || printf '%s\n' "$rec" > "$record_out"
      if printf '%s' "$rec" | python3 -c '
import json,sys
try: ok=json.load(sys.stdin).get("run") == "ok"
except Exception: ok=False
raise SystemExit(0 if ok else 1)'; then
        sent=$((sent + 1))
      else
        rc=$((rc + 1))
      fi
    else
      rc=$((rc + 1))
    fi
  done
  LS_SENT="$sent"
  LS_FAIL=$(( ${LS_FAIL:-0} + rc ))
  [ "$rc" = 0 ] || echo "     of ${3} tries, ${rc} did not finish with run=ok (cumulative ${LS_FAIL} per measurement)"
  [ "$rc" -lt "$3" ] || return 1
}

leak_slab() {
  local D="$1" out="$OUT/fuzz/$cid.$KERNEL.leakslab.json"
  local th="$D/harness.json" ts="$D/seed.json"
  [ -f "$th" ] || th="$H0"
  [ -f "$ts" ] || ts="$SD0"
  local cs="$D/control.seed.json"
  mkdir -p "$OUT/fuzz" "$D"
  rm -f "$out"
  echo " - looking for a leak in the slab object count (declared control ${LEAK_N2} times first · trigger ${LEAK_N1}+$((LEAK_N2 - LEAK_N1)) times)"
  if ! python3 "$S2/bin/assert_oracle.py" --control-seed "$th" "$ts" "$cs" \
       > "$D/control-seed.log" 2>&1; then
    ls_unjudged "$out" "declared control seed could not be generated"
    return 2
  fi
  local W="$OBSDIR/$cid.$KERNEL.slab"
  fx_reset
  ls_drop
  if ! ls_read "$W.cbase.txt"; then
    echo "     !! could not read slabinfo - it is a measurement failure (not 'not reproduced')"
    mkdir -p "$OUT/fuzz"
    printf '%s\n' "{\"cand_id\": \"$cid\", \"kernel\": \"$KERNEL\", \
\"oracle_kind\": \"leak\", \"how\": \"slab_count\", \
\"verdict\": \"measure_failed\", \
\"_why\": \"could not read /proc/slabinfo (0400 - sudo is needed). What could not be \
measured is not a refutation: this pair is counted as the oracle not firing\"}" \
      > "$OUT/fuzz/$cid.$KERNEL.leakslab.json"
    return 2
  fi
  LS_T1=0; LS_T2=0; LS_C=0; LS_FAIL=0
  if ! ls_runs "$th" "$cs" "$LEAK_N2" "$D/control.run.json" \
       || [ "$LS_SENT" -ne "$LEAK_N2" ]; then
    CWHY=$(python3 - "$D/control.run.json" <<'PY'
import json, pathlib, sys
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text())
    print(f"run={d.get('run')}: {str(d.get('why') or '')[:240]}")
except Exception:
    print("the control transcript is missing or invalid")
PY
)
    ls_unjudged "$out" "declared control generation/execution failed ($CWHY)"
    return 2
  fi
  LS_C="$LS_SENT"
  ls_read "$W.c2.txt" || { ls_unjudged "$out" "could not read the control slab count"; return 2; }
  ls_drop
  ls_read "$W.c3.txt" || true
  fx_reset
  ls_drop
  ls_read "$W.base.txt" || { ls_unjudged "$out" "could not read the trigger baseline"; return 2; }
  ls_runs "$th" "$ts" "$LEAK_N1" "$D/trigger.run.json" \
    || { echo " !! could not send the trigger - it is not measured"; return 2; }
  LS_T1="$LS_SENT"
  ls_read "$W.t1.txt" || { echo "     !! could not read t1 - it is not measured"; return 2; }
  ls_runs "$th" "$ts" "$((LEAK_N2 - LEAK_N1))" "$D/trigger.run.json" \
    || { echo "     !! could not send the remaining trigger runs - it is not measured"; return 2; }
  LS_T2=$((LS_T1 + LS_SENT))
  ls_read "$W.t2.txt" || { echo "     !! could not read t2 - it is not measured"; return 2; }
  ls_drop
  ls_read "$W.t3.txt" || echo "     !! could not read it after the reclaim"
  if [ "${LS_FAIL:-0}" -gt "$LEAK_SEND_TOL" ]; then
    echo "     !! sending failed ${LS_FAIL} times (${LEAK_SEND_TOL} allowed) - it is not measured"
    return 2
  fi
  LS_T1="$LS_T1" LS_T2="$LS_T2" LS_C="$LS_C" LS_FAIL="${LS_FAIL:-0}" \
  LEAK_SEND_TOL="$LEAK_SEND_TOL" \
  LEAK_SPEC="$(python3 - "$H0" <<'PY'
import json, pathlib, sys
h = json.loads(pathlib.Path(sys.argv[1]).read_text())
o = h.get("oracle") or []
o = o if isinstance(o, list) else [o]
print(" ".join(str((x or {}).get("spec") or "") for x in o if (x or {}).get("kind") == "leak")[:400])
PY
)" python3 - "$out" "$cid" "$KERNEL" "$W" "$LEAK_N1" "$LEAK_N2" "$LEAK_NOISE" <<'PY'
import datetime, json, os, pathlib, re, sys
out, cid, kern, w, n1, n2, noise = sys.argv[1:8]
n1, n2, noise = int(n1), int(n2), int(noise)


def objs(p):
    """cache name -> active_objs. It is the second column of `/proc/slabinfo`."""
    d = {}
    try:
        t = pathlib.Path(p).read_text(errors="replace")
    except OSError:
        return d
    for line in t.split("\n"):
        if not line or line.startswith("#") or line.startswith("slabinfo"):
            continue
        f = line.split()
        if len(f) < 3:
            continue
        try:
            d[f[0]] = int(f[1])
        except ValueError:
            continue
    return d


base, t1, t2 = objs(f"{w}.base.txt"), objs(f"{w}.t1.txt"), objs(f"{w}.t2.txt")
cb, c2 = objs(f"{w}.cbase.txt"), objs(f"{w}.c2.txt")
t3, c3 = objs(f"{w}.t3.txt"), objs(f"{w}.c3.txt")
spec = os.environ.get("LEAK_SPEC") or ""
named = set(re.findall(r"\b([a-z][a-z0-9_]{3,})\b", spec.lower()))

def alloc_stem(value):
    value = re.sub(r"(?:_cache|_alloc(?:ate)?|_slab)$", "", str(value or ""))
    return value.rstrip("_")

named_stems = {alloc_stem(value) for value in named if alloc_stem(value)}
rows = []
for name in sorted(set(t2) | set(base)):
    d1 = t1.get(name, 0) - base.get(name, 0)
    d2 = t2.get(name, 0) - base.get(name, 0)
    dc = c2.get(name, 0) - cb.get(name, 0)
    d3 = (t3.get(name, 0) - base.get(name, 0)) if t3 else None
    dc3 = (c3.get(name, 0) - cb.get(name, 0)) if c3 else None
    if d2 <= noise:
        continue
    grows = d2 >= d1 + (n2 - n1) // 2 and d1 > noise
    rows.append({"cache": name, "delta_n1": d1, "delta_n2": d2,
                 "control_delta": dc, "grows_with_repeat": bool(grows),
                 "named_in_spec": (name in named or alloc_stem(name) in named_stems),
                 "delta_after_reclaim": d3,
                 "control_delta_after_reclaim": dc3,
                 "survives_reclaim": (None if d3 is None else d3 > noise),
                 "per_run": round(d2 / max(1, n2), 2)})
rows.sort(key=lambda r: (-int(r["grows_with_repeat"]), -r["delta_n2"]))
hit = [r for r in rows
       if r["grows_with_repeat"] and abs(r["control_delta"]) <= noise
       and r["survives_reclaim"] is not False]
verdict = "reported" if hit else ("satisfied" if rows else "unjudged")
d = {"cand_id": cid, "kernel": kern, "oracle_kind": "leak", "how": "slab_count",
     "at": datetime.datetime.now().astimezone().isoformat(),
     "verdict": verdict, "runs": {"trigger_1": n1, "trigger_2": n2,
                                  "control": n2, "noise_allowed": noise},
     "sent": {"trigger": int(os.environ.get("LS_T2") or 0),
              "trigger_first": int(os.environ.get("LS_T1") or 0),
              "control": int(os.environ.get("LS_C") or 0),
              "failed": int(os.environ.get("LS_FAIL") or 0),
              "send_tolerance": int(os.environ.get("LEAK_SEND_TOL") or 1)},
     "control_def": {
         "harness": "the same exact S2 harness as the trigger",
         "seed": "assert_oracle.py --control-seed applied the oracle's declared normal value",
         "same_steps": True, "same_repeats": n2,
         "order": "control first, then reset/reclaim, then trigger",
         "status": "every control execution completed with run=ok",
         "differs_only_in": "only the card's declared trigger field is replaced by its control value",
         "_why": "it sends the same steps the same number of times, so it tells whether the growth is "
                 "'what grows when that many requests come in' or 'what the exact trigger value made'.",
     },
     "reclaim": {"method": "sync + echo 3 > /proc/sys/vm/drop_caches",
                 "baseline_after_reclaim": True,
                 "_pair": "the growth after the reclaim = (the trigger after the reclaim) - (the baseline after the reclaim). "
                          "The baseline is read after a reclaim too - comparing with a baseline from before the reclaim "
                          "brings in the cache the boot piled up as a negative number (measured -12,120).",
                 "read_trigger_after": bool(t3), "read_control_after": bool(c3),
                 "_why": "the growth of a cache that is reclaimed, like dentry or inode, is not a "
                         "leak - only growth that stays after the reclaim is counted."},
     "caches": rows[:12], "hit": hit[:6],
     "spec": spec[:200],
     "_why": {
       "reported": "**the objects of that slab cache grow on every repeat of the trigger and "
                   "the control did not grow** - it is a leak kmemleak cannot see because the reference "
                   "is still alive. The cache name and the growth per run in `hit` are the basis.",
       "satisfied": "there is a cache that grew, but it did not grow with the repeat count, or it grew under "
                    "the control too, or **it did not stay after the cache reclaim** - it is cache warm-up, "
                    "the lab's ordinary variation, or a cache that is reclaimed.",
       "unjudged": "no cache grew - with this input the slab objects do not grow "
                   "(see the kmemleak verdict).",
     }[verdict],
     "_how": f"it reads active_objs with the declared control first ({n2} runs), resets and reclaims, then reads "
             f"the trigger baseline -> trigger {n1} times -> {n2} times. It is a `slab_nomerge` lab, so caches are "
             f"not merged and the names mean something. It is a report only when the growth per run keeps up "
             f"with the repeat count and the control is quiet."}
pathlib.Path(out).write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print(f"  → {out}")
print(f"    the slab leak verdict: {verdict}"
      + (f"  {[ (r['cache'], r['per_run']) for r in hit[:3] ]}" if hit else ""))
PY
  LEAK_SLAB_VERDICT=$(python3 -c "
import json,sys
print(json.load(open(sys.argv[1])).get('verdict') or 'unjudged')" "$out" 2>/dev/null || echo unjudged)
  case "$LEAK_SLAB_VERDICT" in reported) return 0;; *) return 1;; esac
}
