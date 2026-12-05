#!/usr/bin/env bash
set -uo pipefail
S3="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S3/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
EXEC_S2="${S2_PRECISION_EXEC_S2:-$S2}"
EXEC_RUNNER="${S2_PRECISION_RUNNER:-$S3/bin/run_harness.py}"
GEN="${GEN:?GEN is missing - the round 2_gen has to be given (for example runs/<round>/2_gen)}"
LAB_JSON="${LAB_JSON:-$PREP/lab.json}"
V="$PREP/work/vm"
KEY="$V/lab_key"
KERNEL="${KERNEL:-gcov}"
OUT="${OUT:?OUT is missing - the round 3_test has to be given (for example runs/<round>/3_test)}"
export LAB_JSON

cid="${1:?the candidate id}"
H="$GEN/harness/$cid.json"
SD="$GEN/seeds/$cid/0001.json"
[ -f "$H" ] || { echo "no harness: $H" >&2; exit 2; }
[ -f "$SD" ] || { echo "no seed: $SD" >&2; exit 2; }

G="$GEN/out/gen/$cid.json"
if [ -f "$G" ] && [ "$G" -nt "$H" ]; then
  echo "the harness is older than the generated output - run build_harness.py first" >&2
  echo "  $G is newer than $H" >&2
  exit 6
fi

if [ "${S2_PRECISION_REFEREE:-0}" != 1 ]; then
python3 "$S2/bin/provenance.py" admit "$H" >/dev/null 2>&1 || {
  echo "the harness's provenance stamp does not match the current S2:" >&2
  python3 "$S2/bin/provenance.py" admit "$H" >&2
  exit 6
}
fi

eval "$(GCOV_PREFIX="${GCOV_PREFIX:-}" python3 - "$LAB_JSON" "$KERNEL" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
k = d["kernels"][sys.argv[2]]
print(f'HAS_GCOV={"1" if k.get("gcov") else "0"}')
print(f'GCOV_ROOT={d["gcov"]["debugfs"]}')
print(f'LAB_EXPORT={d["export"]["path"]}')
print(f'GCOV_PREFIX={os.environ.get("GCOV_PREFIX") or d["gcov"].get("build_prefix") or ""}')
PY
)" || { echo "cannot read the kernel $KERNEL from lab.json" >&2; exit 2; }
[ "$HAS_GCOV" = 1 ] || { echo "the kernel $KERNEL has no gcov - the reach cannot be measured" >&2; exit 2; }
if [ -z "$GCOV_PREFIX" ]; then
  _bo="$(cd "$PREP/work/build/gcov" 2>/dev/null && pwd)"
  GCOV_PREFIX="${_bo#/}"
fi
[ -n "$GCOV_PREFIX" ] || { echo "GCOV_PREFIX is empty - it is the absolute path of the gcov kernel's **build output directory** (the O= of 01_config.sh gcov, usually work/build/gcov) with the leading / taken off. Give it as gcov.build_prefix in lab.json or as GCOV_PREFIX" >&2; exit 2; }

LAB_KERNEL="$KERNEL" LAB_KEY="$KEY" . "$PREP/probes/labssh.sh"
SRV_PORT="$LAB_SRV_SSH"; CLI_PORT="$LAB_CLI_SSH"
GUEST_LAB="${GUEST_LAB:-$LAB_GUEST_LAB}"
srv() { srv_in "$@"; }
cli() { cli_in "$@"; }

mapfile -t FILES < <(python3 -c "
import json,sys
h=json.load(open('$H'))
fs={t['file'] for t in h.get('reach_targets') or [] if t.get('file')}
tp=h.get('trigger_point') or {}
if tp.get('file'): fs.add(tp['file'])
fs.update(g.get('file') for g in h.get('path_gates') or [] if g.get('file'))
fs.update(f for f in (h.get('expected_order_files') or {}).values() if f)
print('\n'.join(sorted(fs)))")
[ "${#FILES[@]}" -gt 0 ] || { echo "reach_targets has no file" >&2; exit 2; }

mkdir -p "$OUT/run" "$OUT/gcov" "$OUT/reach" "$OUT/trace/plan" \
         "$OUT/trace/background" "$OUT/signals"
echo "-- $cid  kernel $KERNEL (srv $SRV_PORT / cli $CLI_PORT)"
echo "  ${#FILES[@]} target files: ${FILES[*]}"

if ! PREP="$PREP" LAB_JSON="$LAB_JSON" KERNEL="$KERNEL" \
     bash "$S3/bin/lab_health.sh"; then
  exit 75
fi

AVAIL="$OUT/trace/plan/$cid.available"
SYMS="$OUT/trace/plan/$cid.kallsyms"
PLAN="$OUT/trace/plan/$cid.json"
TRACE="$OUT/trace/$cid.txt"
BOOT_ID=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null | tr -d '\r')
srv 'sudo cat /sys/kernel/tracing/available_filter_functions' </dev/null > "$AVAIL" || exit 1
srv 'sudo cat /proc/kallsyms' </dev/null > "$SYMS" || exit 1
python3 "$S3/bin/s3_order.py" plan "$H" "$AVAIL" "$SYMS" "$PLAN" \
  --source "$ROOT/0_Pipeline_Preparation/work/src/linux-7.4-rc4" || exit 1
python3 - "$PLAN" "$AVAIL" "${S3_FILTERS:-}" > "$OUT/trace/plan/$cid.filters" <<'PY'
import json, pathlib, sys
d=json.load(open(sys.argv[1]))
available={line.split()[0] for line in pathlib.Path(sys.argv[2]).read_text().splitlines() if line.split()}
if sys.argv[3] and pathlib.Path(sys.argv[3]).is_file():
    wanted=pathlib.Path(sys.argv[3]).read_text().split()
else:
    wanted=d.get("filters") or []
print("\n".join(fn for fn in wanted if fn in available))
PY
FILTER_SHA=$(sha256sum "$OUT/trace/plan/$cid.filters" | cut -c1-16)
BGTRACE="$OUT/trace/background/${LAB_WORKER_TAG}.${BOOT_ID}.${FILTER_SHA}.txt"
TPROBE=$(python3 -c "import json;print(json.load(open('$PLAN')).get('trigger_probe') or '')")
TEVENT="s3_${cid//-/_}"
TR="/sys/kernel/tracing/instances/s3"

echo "  arming ftrace for the expected order"
srv "sudo mkdir -p $TR; sudo sh -c 'echo 0 > $TR/tracing_on; echo function > $TR/current_tracer; echo 1 > $TR/options/stacktrace; : > $TR/set_ftrace_filter; : > $TR/trace'" </dev/null || exit 1
if [ -s "$OUT/trace/plan/$cid.filters" ]; then
  srv "sudo tee $TR/set_ftrace_filter >/dev/null" \
    < "$OUT/trace/plan/$cid.filters" || exit 1
fi
if [ -n "$TPROBE" ]; then
  srv "sudo sh -c 'echo p:$TEVENT $TPROBE >> /sys/kernel/tracing/kprobe_events; echo 1 > $TR/events/kprobes/$TEVENT/enable'" \
    </dev/null || { echo "  !! could not attach the trigger kprobe $TPROBE" >&2; TPROBE=""; }
fi
srv "cat > /tmp/s3_trace_marker_server.py" < "$S3/bin/trace_marker_server.py" || exit 1
srv "sudo sh -c 'test ! -s /run/s3-trace-marker.pid || kill \$(cat /run/s3-trace-marker.pid) 2>/dev/null || true; rm -f /run/s3-trace-marker.pid'" \
  </dev/null >/dev/null || exit 1
srv "sudo sh -c 'nohup python3 /tmp/s3_trace_marker_server.py 19123 $TR/trace_marker >/tmp/s3-trace-marker.log 2>&1 & echo \$! > /run/s3-trace-marker.pid'" \
  </dev/null >/dev/null || exit 1
sleep 1

if [ ! -s "$BGTRACE" ]; then
  srv "sudo sh -c 'echo 1 > $TR/tracing_on'; echo 'S3 BACKGROUND BG_START' | sudo tee $TR/trace_marker >/dev/null" </dev/null || exit 1
  sleep "${S3_BACKGROUND_S:-2}"
  srv "echo 'S3 BACKGROUND BG_END' | sudo tee $TR/trace_marker >/dev/null; sudo sh -c 'echo 0 > $TR/tracing_on'; sudo cat $TR/trace; sudo sh -c ': > $TR/trace'" \
    </dev/null > "$BGTRACE" || exit 1
fi

echo "  uploading the code, tables, lab, harness and seed to the guest"
cli "mkdir -p $GUEST_LAB/2/bin $GUEST_LAB/2/xdr $GUEST_LAB/2/out/xdr \
     $GUEST_LAB/2/harness $GUEST_LAB/2/seeds/$cid $GUEST_LAB/3/bin" </dev/null || exit 1
for f in bin/rpclib.py bin/xdr.py bin/seed.py bin/concurrency.py bin/lab.py xdr/field_roles.json; do
  src="$EXEC_S2/$f"
  [ -f "$src" ] || src="$S2/$f"
  [ -f "$src" ] || { echo "missing referee helper: $f" >&2; exit 1; }
  cli "cat > $GUEST_LAB/2/$f" < "$src" || exit 1
done
for f in "$EXEC_S2"/out/xdr/*.json; do
  cli "cat > $GUEST_LAB/2/out/xdr/$(basename "$f")" < "$f" || exit 1
done
cli "cat > $GUEST_LAB/lab.json" < "$LAB_JSON" || exit 1
cli "cat > $GUEST_LAB/3/bin/run_harness.py" < "$EXEC_RUNNER" || exit 1
cli "cat > $GUEST_LAB/2/harness/$cid.json" < "$H" || exit 1
cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$SD" || exit 1

echo "  removing the previous result files"
cli "sudo rm -f /tmp/$cid.result.json" </dev/null || exit 1

ISO_WHY=""
LOCKS0=0; LOCKS1=0
PROBE="unmeasured"
if [ "${ISOLATE:-1}" = 1 ]; then
  echo "  isolation before the measurement - unlock_filesystem"
  if srv 'sudo bash -c "echo '"$LAB_EXPORT"' > /proc/fs/nfsd/unlock_filesystem"'        </dev/null >/dev/null 2>&1; then
    ISO_WHY="unlock_filesystem"
    sleep 1
    LOCKS0=$(srv 'sudo bash -c "grep -c POSIX /proc/locks || true"' </dev/null | tr -d " \r")
  else
    ISO_WHY="unlock_filesystem failed - measured with no isolation"
    echo "    !! $ISO_WHY" >&2
  fi
else
  ISO_WHY="ISOLATE=0 - it was not isolated"
  echo "  (isolation skipped: $ISO_WHY)"
fi

echo "  gcov reset"
. "$PREP/probes/fxreset.sh"

fx_reset
srv 'sudo bash -c "echo 0 > '"$GCOV_ROOT"'/reset"' </dev/null || exit 1

if [ "$(python3 - "$H" <<'PY'
import json, re, sys
h = json.load(open(sys.argv[1]))
hold = "GRACE" in json.dumps(h, ensure_ascii=False)
fns = [t.get("fn") or "" for t in h.get("reach_targets") or []]
ends = [f for f in fns if re.search(r"end_grace|grace_period|grace_ended", f)]
print("1" if not (hold or ends) else "0")
PY
)" = 1 ]; then
  . "$PREP/probes/grace_wait.sh"
  grace_wait
fi
echo "  running the harness"
srv "sudo dmesg --read-clear >/dev/null; sudo sh -c 'echo 1 > $TR/tracing_on'; echo 'S3 $cid HARNESS_START' | sudo tee $TR/trace_marker >/dev/null" \
  </dev/null || exit 1
cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
  S3_TRACE_MARKER=10.0.0.1:19123 \
  python3 $GUEST_LAB/3/bin/run_harness.py \
  $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
  --out /tmp/$cid.result.json" </dev/null | sed 's/^/    /'
cli "cat /tmp/$cid.result.json" </dev/null > "$OUT/run/$cid.json" || {
  echo "there is no result file - the runner could not write a result" >&2; exit 1; }
[ -s "$OUT/run/$cid.json" ] || { echo "the result file is empty" >&2; exit 1; }

CHECK_TRANSPORT=$(python3 -c "import json; d=json.load(open('$OUT/run/$cid.json')); s=json.dumps(d); print(1 if d.get('run') == 'transport_error' or 'Cannot assign requested address' in s else 0)" \
  2>/dev/null || echo 0)
if [ "$CHECK_TRANSPORT" = 1 ]; then
  echo "  transport failure - checking the lab before treating it as a candidate failure"
  if ! PREP="$PREP" LAB_JSON="$LAB_JSON" KERNEL="$KERNEL" \
       bash "$S3/bin/lab_health.sh"; then
    rm -f "$OUT/run/$cid.json"
    exit 75
  fi
fi

DEFER=$(python3 -c "
import json,sys
h=json.load(open('$H'))
w=[int(t.get('deferred_wait_s') or 0) for t in (h.get('reach_targets') or [])]
print(max(w) if w else 0)" 2>/dev/null || echo 0)
if [ "${DEFER:-0}" -gt 0 ]; then
  echo "  there is a deferred target - waiting the soft timeout of ${DEFER} s (collecting after that)"
  sleep "$DEFER"
fi

srv "echo 'S3 $cid HARNESS_END' | sudo tee $TR/trace_marker >/dev/null; sudo sh -c 'echo 0 > $TR/tracing_on'; sudo cat $TR/trace" \
  </dev/null > "$TRACE" || exit 1
srv 'sudo dmesg --read-clear' </dev/null > "$OUT/signals/$cid.dmesg" 2>/dev/null || true
STRONG=0
grep -qE '(^|[[:space:]])(BUG:|Oops:|Kernel panic|blocked for more than|soft lockup|hard LOCKUP)' \
  "$OUT/signals/$cid.dmesg" && STRONG=1 || true
if [ -s "$OUT/run/$cid.json" ]; then
python3 - "$OUT/run/$cid.json" <<'PY' >/dev/null || STRONG=1
import json, sys
raise SystemExit(0 if json.load(open(sys.argv[1])).get("run") != "server_unresponsive" else 1)
PY
fi
srv "sudo sh -c ': > $TR/trace; [ ! -e $TR/events/kprobes/$TEVENT/enable ] || echo 0 > $TR/events/kprobes/$TEVENT/enable; echo '-:$TEVENT' >> /sys/kernel/tracing/kprobe_events 2>/dev/null || true; test ! -s /run/s3-trace-marker.pid || kill \$(cat /run/s3-trace-marker.pid) 2>/dev/null || true; rm -f /run/s3-trace-marker.pid'" \
  </dev/null >/dev/null 2>&1 || true

echo "  collecting gcov"
inc=()
for f in "${FILES[@]}"; do inc+=("$GCOV_PREFIX/$(dirname "$f")"); done
mapfile -t inc < <(printf '%s\n' "${inc[@]}" | sort -u)
srv "sudo bash -c 'rm -rf /tmp/gcov-snap && mkdir -p /tmp/gcov-snap && cd $GCOV_ROOT && n=\$(find ${inc[*]} -name \"*.gcda\" -printf x 2>/dev/null | wc -c) && [ \"\$n\" -gt 0 ] || { echo \"there are 0 .gcda - GCOV_PREFIX is wrong\" >&2; exit 3; } && (find ${inc[*]} -name \"*.gcda\" -exec cp --parents {} /tmp/gcov-snap/ \; 2>/dev/null || true) && tar czf - -C /tmp/gcov-snap .'" </dev/null \
  > "$OUT/gcov/$cid.tar.gz"
GST=$?
if [ "$GST" -ne 0 ]; then
  if [ "$GST" -eq 3 ] && python3 "$S2/bin/off_profile.py" --measure "$cid" "$H"        "$OUT/../off_profile" "${FILES[@]}"; then
    echo "  outside the target profile - 0 .gcda is because that path is not in this lab" >&2
    exit 5
  fi
  echo "the gcov collection failed (exit $GST)" >&2
  exit 1
fi
echo "    $(du -h "$OUT/gcov/$cid.tar.gz" | cut -f1)"

mapfile -t GATE_LINES < <(python3 - "$H" <<'PY'
import json, sys
h=json.load(open(sys.argv[1])); t=h.get("trigger_point") or {}
if t.get("file") and t.get("line"): print(f"{t['file']}:{t['line']}")
if t.get("file") and t.get("l5_line"): print(f"{t['file']}:{t['l5_line']}")
for g in h.get("path_gates") or []:
    for key in ("line", "reject_line"):
        if g.get("file") and g.get(key): print(f"{g['file']}:{g[key]}")
PY
)
_line=(); for x in "${GATE_LINES[@]}"; do _line+=(--line "$x"); done
python3 "$S3/bin/gcov_calls.py" "$OUT/gcov/$cid.tar.gz" "$OUT/gcov/$cid.json" \
  "${FILES[@]}" "${_line[@]}" | sed 's/^/    /' || exit 1

CTRL_RUN=""
if [ "${S2_PRECISION_REFEREE:-0}" != 1 ] && \
   python3 "$S2/bin/assert_oracle.py" --has-control "$H" >/dev/null 2>&1; then
  echo "  a machine oracle with a control - running the control request too (it is outside the gcov window)"
  CSD="$OUT/run/$cid.control.seed.json"
  if python3 "$S2/bin/assert_oracle.py" --control-seed "$H" "$SD" "$CSD" \
       | sed 's/^/    /'; then
    fx_reset
    cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$CSD" || exit 1
    cli "sudo rm -f /tmp/$cid.control.json" </dev/null || exit 1
    cli "sudo S2=$GUEST_LAB/2 LAB_JSON=$GUEST_LAB/lab.json \
      python3 $GUEST_LAB/3/bin/run_harness.py \
      $GUEST_LAB/2/harness/$cid.json $GUEST_LAB/2/seeds/$cid/0001.json \
      --out /tmp/$cid.control.json" </dev/null | sed 's/^/    /'
    if cli "cat /tmp/$cid.control.json" </dev/null > "$OUT/run/$cid.control.json" \
         && [ -s "$OUT/run/$cid.control.json" ]; then
      CTRL_RUN="$OUT/run/$cid.control.json"
      python3 - "$CTRL_RUN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"    the control run: run={d.get('run')} · drove the path={d.get('drove_path')}")
if not d.get("drove_path"):
    print("    !! **the control did not drive the path** - nothing can be judged with this control "
          "(S4 writes it as unjudged). A control has to be the one with only the trigger value "
          "changed to a normal one")
PY

    else
      echo "    !! there is no result file for the control run - leaving it with no control" >&2
    fi
    cli "cat > $GUEST_LAB/2/seeds/$cid/0001.json" < "$SD" || exit 1
  fi
fi

if [ "${ISOLATE:-1}" = 1 ]; then
  srv 'sudo bash -c "echo '"$LAB_EXPORT"' > /proc/fs/nfsd/unlock_filesystem"'     </dev/null >/dev/null 2>&1 || true
  sleep 1
  LOCKS1=$(srv 'sudo bash -c "grep -c POSIX /proc/locks || true"' </dev/null | tr -d " \r")
  PROBE=$(( ${LOCKS1:-0} - ${LOCKS0:-0} ))
  echo "  isolation after the measurement (outside the gcov window) - unlock_filesystem · POSIX locks ${LOCKS0:-?} -> ${LOCKS1:-?} (delta ${PROBE})"
fi

PREP="$PREP" S2="$S2" S3_BIN="$S3/bin" ISO_WHY="$ISO_WHY" PROBE="$PROBE" \
  DEFER="${DEFER:-0}" CTRL_RUN="$CTRL_RUN" \
  PREV_CAND="$(cat "$OUT/.last_cand" 2>/dev/null || echo '')" \
  python3 - "$H" "$OUT/run/$cid.json" "$OUT/gcov/$cid.json" \
  "$OUT/reach/$cid.json" "$KERNEL" <<'PY'
import json, os, pathlib, sys
sys.path.insert(0, str(pathlib.Path(os.environ["S2"]) / "bin"))
import lab as LABJSON
h = json.loads(pathlib.Path(sys.argv[1]).read_text())
run = json.loads(pathlib.Path(sys.argv[2]).read_text())
_covj = json.loads(pathlib.Path(sys.argv[3]).read_text())
cov = _covj["files"]
unins = set(_covj.get("uninstrumented") or [])
out = {"cand_id": h["cand_id"], "kernel": sys.argv[5], "run": run["run"],
       "drove_path": run["drove_path"], "first_mismatch": run["first_mismatch"],
       "targets": []}
_cr = os.environ.get("CTRL_RUN") or ""
if _cr and pathlib.Path(_cr).is_file():
    _c = json.loads(pathlib.Path(_cr).read_text())
    out["control"] = {
        "run": _c.get("run"), "drove_path": _c.get("drove_path"),
        "first_mismatch": _c.get("first_mismatch"),
        "useless": not _c.get("drove_path"),
        "why": ("the control drove the same path as the trigger - S4 compares with this"
                if _c.get("drove_path") else
                "**the control did not drive the path** - nothing can be judged with that control. "
                "A control has to be the one with only the trigger value changed to a normal one")}
for t in h.get("reach_targets") or []:
    fn, f = t["fn"], t.get("file")
    calls = None
    if f and cov.get(f):
        e = cov[f].get(fn)
        calls = e["calls"] if e else None
    out["targets"].append({"fn": fn, "file": f, "why": t["why"],
                           "calls": calls,
                           **({"uninstrumented": True} if f in unins else {}),
                           "reached": bool(calls) if calls is not None else None,
                           **({"drivable": False, "why_not": t.get("why_not")}
                              if t.get("drivable") is False else {})})
out["unmapped"] = [t["fn"] for t in out["targets"]
                   if t["reached"] is None and t.get("drivable") is not False]
known = [t for t in out["targets"] if t["reached"] is not None]
hit = [t for t in known if t["reached"]]
out["reach"] = ("reached" if known and len(hit) == len(known)
                else "partial" if hit else
                "not_reached" if known else "unmeasured")
out["reached_n"] = len(hit)
out["measurable_n"] = len(known)
out["missing"] = [t["fn"] for t in known if not t["reached"]]
out["uninstrumented"] = [t["fn"] for t in out["targets"] if t.get("uninstrumented")]
need, unknown = LABJSON.oracle_kernels(h.get("oracle") or [])
out["oracle_verdict"] = "unjudged"
out["oracle_why"] = ("the measurement looks only as far as the reach. **The oracle is S4's to see in dmesg** - "
                     "gate=pass does not mean 'it was confirmed' but 'a packet reached it'")
out["oracle_kernel_needed"] = need
out["isolation"] = {
    "what": os.environ.get("ISO_WHY") or "",
    "posix_locks_delta": os.environ.get("PROBE") or "unmeasured",
    "prev_cand": os.environ.get("PREV_CAND") or None,
    "_why": "the export is written into /proc/fs/nfsd/unlock_filesystem before and after the measurement "
            "(it does not trigger grace - measured). Restarting nfs-server is not a means. "
            "**The isolation after the measurement happens once the gcov window is closed** - "
            "inside the window the functions that the unlock_filesystem write runs itself are "
            "counted as reached by the harness, which measures the isolation and not the "
            "harness. "
            "posix_locks_delta is the difference in the POSIX lock count before and after the measurement - the "
            "server's own background FLOCK (2 measured, not on our inode) is not counted. If it is not 0, "
            "this candidate left state behind and the next candidate's measurement runs on top of it. "
            "**This delta says nothing about whether the cache is warm** - that is a separate measurement "
            "that counts nlm_fopen with a stage-1 NLM TEST harness",
    "_order": "isolation -> gcov reset -> the harness -> the deferred wait -> the gcov collection -> isolation",
}
out["ops"] = [{"step": st.get("i"), "ops": st.get("ops_statuses"),
               "missed": st.get("ops_expect_missed")}
              for st in (run.get("steps") or []) if st.get("ops_statuses")]
out["oracle_steps"] = run.get("oracle_steps") or []
out["oracle_observed"] = run.get("oracle_observed") or []
if unknown:
    out["oracle_match_unmapped"] = unknown
out["undrivable_missing"] = [t["fn"] for t in out["targets"]
                             if t.get("drivable") is False and t.get("reached") is False]
if run["run"] in ("precondition_failed",):
    out["gate"], out["gate_why"] = "blocked", run.get("why")
elif run["run"] == "server_unresponsive":
    out["gate"] = "blocked"
    out["server_unresponsive"] = True
    out["gate_why"] = ("**the server stopped answering** - " + str(run.get("why") or "")
                       + ". This is not a defect of the harness but a result. It is not "
                         "regenerated. S4 confirms it with a reboot and dmesg")
elif out["run"] != "ok":
    out["gate"] = "regenerate"
    out["gate_why"] = (f"run={out['run']}"
                       + (f" — {run.get('why')}" if run.get("why") else ""))
elif not out["drove_path"]:
    out["gate"] = "regenerate"
    _om = [m for st in (run.get("steps") or [])
           for m in (st.get("ops_expect_missed") or [])]
    out["gate_why"] = (f"not as the path says - it disagreed at steps[{out['first_mismatch']}]"
                       + (f" (op {_om[0].get('op')}: got "
                          f"{_om[0].get('observed')} != expected {_om[0].get('expect')}"
                          + (f", and {len(_om) - 1} more" if len(_om) > 1 else "")
                          + ")" if _om else "")
                       + f" (the oracle steps {out['oracle_steps']} were left out of this verdict)")
elif out["reach"] == "reached":
    out["gate"], out["gate_why"] = "pass", None
elif out["measurable_n"] == 0 and out["uninstrumented"]:
    out["gate"] = "blocked"
    out["gate_why"] = (f"it cannot be measured because the target files have no instrumentation (.gcno) - "
                       f"{out['uninstrumented']}. They are files the gcov build did not instrument, "
                       f"or headers. It is not a defect of the harness")
elif out["undrivable_missing"]:
    out["gate"] = "blocked"
    out["gate_why"] = (
        f"reached {out['reached_n']}/{out['measurable_n']} - what was not reached, "
        f"{out['undrivable_missing']}, **cannot be driven by a harness**: it is only entered from an "
        f"RPC completion callback and there is no callback listener. Regenerating does not reach it (a lab capability problem)")
else:
    out["gate"] = "regenerate"
    out["gate_why"] = (f"reached {out['reached_n']}/{out['measurable_n']} - "
                       f"what was not reached: {out['missing']}")
sys.path.insert(0, str(pathlib.Path(os.environ["S3_BIN"])))
import provenance as _s3prov
out["_stamp"] = _s3prov.transcript_stamp(harness=sys.argv[1], kernel=sys.argv[5])
out["_stamp"]["deferred_wait_s"] = int(os.environ.get("DEFER") or 0)
pathlib.Path(sys.argv[4]).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
try:
    _rp = pathlib.Path(sys.argv[2])
    _rj = json.loads(_rp.read_text())
    _rj["_stamp"] = out["_stamp"]
    _rp.write_text(json.dumps(_rj, ensure_ascii=False, indent=1) + "\n")
except (OSError, ValueError) as _e:
    print(f"    !! could not put the stamp into the run JSON: {_e}")
pathlib.Path(sys.argv[4]).parent.parent.joinpath(".last_cand").write_text(h["cand_id"])
for _o in out["oracle_observed"]:
    print(f"    the oracle step steps[{_o['i']}] {_o['proc']}: observed {_o['distinct']} "
          f"(expect_reply {_o['expect_reply']}) - **the verdict is judge.py's to make**")
if out["isolation"]["posix_locks_delta"] not in ("0", 0, "unmeasured"):
    print(f"    !! the POSIX locks changed by {out['isolation']['posix_locks_delta']} "
          f"between before and after the measurement - this candidate left state behind and the next candidate's measurement runs on top of it "
          f"")
print(f"  reach={out['reach']}  {out['reached_n']}/{out['measurable_n']}  "
      f"gate={out['gate']}")
if out["gate_why"]:
    print(f"    the reason: {out['gate_why']}")
if need:
    print(f"    the oracle verdict: unjudged - it has to be measured separately on the {need} kernel")
if unknown:
    print(f"    !! the match of the sanitizer oracle points at no kernel: {unknown}")
for t in out["targets"]:
    mark = {True: "reached", False: "not reached", None: "cannot be measured"}[t["reached"]]
    if t.get("drivable") is False and not t["reached"]:
        mark += "  * a harness cannot drive it"
    print(f"    {t['fn']:28s} {str(t['file'] or '-'):24s} "
          f"calls={t['calls']}  {mark}")
if out["undrivable_missing"]:
    print(f"  the targets that cannot be driven {out['undrivable_missing']} - the lab has no callback listener. "
          f"It is not regenerated")
if out["missing"]:
    print(f"  what was not reached: {out['missing']}")
PY

ORDER_TMP="$OUT/reach/$cid.order.json"
_strong=(); [ "$STRONG" = 1 ] && _strong=(--strong-signal)
python3 "$S3/bin/s3_order.py" judge "$PLAN" "$TRACE" "$OUT/gcov/$cid.json" \
  "$cid" "$ORDER_TMP" "${_strong[@]}" --harness-window || exit 1
S3_BIN="$S3/bin" python3 - "$OUT/reach/$cid.json" "$ORDER_TMP" "$PLAN" "$BGTRACE" "$cid" <<'PY'
import importlib.util, json, os, pathlib, sys
reachp, orderp, planp, bgp = map(pathlib.Path, sys.argv[1:5])
cid = sys.argv[5]
r=json.loads(reachp.read_text()); o=json.loads(orderp.read_text()); p=json.loads(planp.read_text())
q=pathlib.Path(os.environ['S3_BIN'])/'s3_order.py'
spec=importlib.util.spec_from_file_location('_ord', q)
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
fns={x for xs in p.get('traceable',{}).values() for x in xs}
bev=[x['function'] for x in m.events(bgp.read_text(errors='replace'), cid, fns, 'BG')]
borders={k:m.order_result(v, bev) for k,v in p.get('traceable',{}).items()}
o['background_order']={'passed': all(x['passed'] for x in borders.values()),
                       'orders': borders, 'observed': bev}
r.update(o); reachp.write_text(json.dumps(r,ensure_ascii=False,indent=1)+'\n')
orderp.unlink(missing_ok=True)
print(f"  order={r['order_passed']} trigger_line={r['trigger_line'].get('count')} "
      f"background_accidental={r['background_order']['passed']} gate={r['gate']}")
PY
