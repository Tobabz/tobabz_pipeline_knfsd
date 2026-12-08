#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
S4="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
S3="${S3:-$ROOT/3_LLM_Product_Testing}"
KERNEL="${1:-}"
WHICH="${2:-all}"
case "$KERNEL" in gcov|kasan|kcsan|kmsan) ;; *)
  echo "usage: labcheck.sh <gcov|kasan|kcsan|kmsan> [leak_kmemleak|crash_confirm|all]" >&2
  exit 2;; esac

export LAB_JSON="${LAB_JSON:-$PREP/lab.json}"
export PREP
LAB_KERNEL="$KERNEL" LAB_WORKER="${LAB_WORKER:-0}" . "$PREP/probes/labssh.sh"
srv() { srv_in "$@"; }
cli() { cli_in "$@"; }
TAG="${LAB_WORKER_TAG:-$KERNEL}"
EV="$S4/evidence"
mkdir -p "$EV"
OUT="${OUT:-$EV/labcheck-out}"
cid="labcheck"
mkdir -p "$OUT/fuzz/dmesg"
OBSDIR="$OUT/fuzz/dmesg"
H0="$EV/labcheck.harness.json"
SD0="$EV/labcheck.seed.json"
[ -f "$H0" ] || echo '{"cand_id":"labcheck","oracle":[]}' > "$H0"
[ -f "$SD0" ] || echo '{}' > "$SD0"
GUEST_LAB="${LAB_GUEST_LAB}"
fx_reset() { :; }

BOOT0=""
alive() {
  local b l
  b=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '
')
  [ -n "$b" ] || { echo "the server does not answer (ssh failed)"; return 1; }
  [ -z "$BOOT0" ] && BOOT0="$b"
  [ "$b" = "$BOOT0" ] || { echo "it rebooted (the boot_id changed) - treating it as a crash"; return 1; }
  l=$(srv 'pgrep -c lockd || true' </dev/null 2>/dev/null | tr -d ' 
')
  [ "${l:-0}" -ge 1 ] || { echo "there is no lockd thread - it died"; return 1; }
  return 0
}

sha_of() { sha256sum "$1" | cut -d' ' -f1; }
ok=0
fail=0

srv true </dev/null >/dev/null 2>&1 \
  || { echo "!! ssh does not connect to the $KERNEL server - bring the lab up first" >&2; exit 2; }
UNAME=$(srv 'uname -r' </dev/null 2>/dev/null | tr -d '\r')
export S2P="$S2"
LABVER=$(S2P="$S2" python3 -c "
import importlib.util, pathlib, os
q = pathlib.Path(os.environ['S2P']) / 'bin/provenance.py'
spec = importlib.util.spec_from_file_location('_p', q)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(m.lab_version())" 2>/dev/null || echo "")

write_ev() {
  python3 - "$EV/$1.$TAG.labcheck.json" "$1" "$2" "$3" "$4" "$S4/bin/$1.sh" \
           "$KERNEL" "$TAG" "$UNAME" "$LABVER" <<'PY'
import datetime, hashlib, json, pathlib, sys
out, name, verdict, why, nums, src, kern, tag, uname, labver = sys.argv[1:11]


def _num(s):
    s = (s or "").replace("\n", " ").replace("\r", " ")
    try:
        return json.loads(s) if s.strip().startswith("{") else {"raw": s.strip()}
    except ValueError as e:
        return {"raw": s.strip()[:300], "parse_error": str(e)}
d = {"executor": name, "verdict": verdict,
     "at": datetime.datetime.now().astimezone().isoformat(),
     "executor_sha256": "sha256:" + hashlib.sha256(
         pathlib.Path(src).read_bytes()).hexdigest()[:16],
     "kernel": kern, "worker_tag": tag, "lab_uname": uname,
     "lab_version": labver,
     "numbers": (_num(nums)),
     "why": why,
     "_why": "**it is a record confirmed with a positive control** - this runner caught and showed "
             "a signal made on purpose. 'It was read' is not enough. fuzz.sh "
             "calls that runner only when the sha256 of the runner file and the lab kernel are the same as now "
             "- fix it and it has to be confirmed again."}
pathlib.Path(out).write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print(f"  → {out}  [{verdict}]")
PY
  local st=$?
  [ "$st" = 0 ] || { echo "  !! could not write the lab check record (the gate does not open)"; return 1; }
  [ -s "$EV/$1.$TAG.labcheck.json" ] || { echo "  !! the lab check record is empty"; return 1; }
}

check_crash_confirm() {
  echo "== crash_confirm - the positive control (killing it on purpose with sysrq)"
  . "$S4/bin/crash_confirm.sh"
  local B0 B1
  B0=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
  echo "  the boot_id before killing it: ${B0:0:12}..."
  srv 'echo c | sudo tee /proc/sysrq-trigger' </dev/null >/dev/null 2>&1 &
  sleep 12
  local WHY
  WHY=$(alive 2>/dev/null) || true
  if [ -z "$WHY" ]; then
    echo "  !! it was killed but alive says 'it is alive' - it does not notice"
    write_ev crash_confirm fail "it was killed with sysrq but alive did not notice" '{}'
    cc_reboot >/dev/null 2>&1 || true
    return 1
  fi
  echo "  (ok) it noticed the death: $WHY"
  cc_console labcheck
  echo "  the console strand: $CC_CLASS   the line: ${CC_LINE:0:100}"
  local CLS="$CC_CLASS"
  if ! cc_reboot >/dev/null 2>&1; then
    echo "  !! could not bring the lab back"
    write_ev crash_confirm fail "it noticed the death but could not bring the lab back" \
      "{\"detected\": true, \"console_class\": \"$CLS\"}"
    return 1
  fi
  B1=$(srv 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null | tr -d '\r')
  if [ -z "$B1" ] || [ "$B1" = "$B0" ]; then
    echo "  !! the boot_id did not change after bringing it back ($B1)"
    write_ev crash_confirm fail "the boot_id is unchanged after bringing it back" \
      "{\"detected\": true, \"console_class\": \"$CLS\"}"
    return 1
  fi
  echo "  (ok) brought it back - the new boot_id ${B1:0:12}..."
  if [ "$CLS" = no_log ]; then
    echo "  !! could not find the death line in the console (the strand no_log)"
    write_ev crash_confirm fail "it noticed the death but there is nothing in the console" \
      "{\"detected\": true, \"console_class\": \"no_log\", \"recovered\": true}"
    return 1
  fi
  write_ev crash_confirm ok "the positive control: killed it with sysrq, noticed it, classified the console and brought it back" \
    "{\"detected\": true, \"console_class\": \"$CLS\", \"recovered\": true, \"boot_id_changed\": true}" \
    || return 1
  return 0
}

LABCHECK_RUNS="${LABCHECK_RUNS:-3}"
thrice() {
  local n="$LABCHECK_RUNS" i ok=0
  for i in $(seq 1 "$n"); do
    echo "-- the positive control $i/$n"
    "$1" && ok=$((ok + 1))
  done
  python3 - "$EV/$2.$TAG.labcheck.json" "$ok" "$n" <<'PYR'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]); ok, n = int(sys.argv[2]), int(sys.argv[3])
d = json.loads(p.read_text()) if p.is_file() else {}
d["runs"], d["runs_ok"] = n, ok
d["_runs_why"] = ("**the positive control runs 3 times**. With one run "
                  "'it showed once then' cannot be told from 'it always shows'. "
                  + (f"{ok}/{n} - passed" if ok == n else
                     f"{ok}/{n} - the verdicts of this oracle are not counted"))
if ok != n:
    d["verdict"] = "fail"
    d["why"] = f"the positive control {ok}/{n} (3/3 is required). " + str(d.get("why") or "")
p.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
print(f"  the positive control {ok}/{n} -> {p}")
PYR
  [ "$ok" = "$n" ]
}

check_leak_kmemleak() {
  echo "== leak_kmemleak - the positive control (does kmemleak see a leak made on purpose)"
  . "$S4/bin/leak_kmemleak.sh"
  lk_positive "$EV/lk.$TAG"
  local rc=$?
  if [ "$rc" = 0 ]; then
    write_ev leak_kmemleak ok \
      "the positive control: saw the object leaked on purpose in the final scan · no traffic 0" \
      "{\"scan1\": ${LK_N1:-0}, \"scan2\": ${LK_N2:-0}, \"notraffic\": ${LK_NT:-0}, \"module\": \"${LK_MOD:-}\"}" || return 1
    return 0
  fi
  write_ev leak_kmemleak fail "$LK_WHY" \
    "{\"scan1\": ${LK_N1:-0}, \"scan2\": ${LK_N2:-0}, \"notraffic\": ${LK_NT:-0}, \"module\": \"${LK_MOD:-}\", \"rc\": $rc}"
  return 1
}

case "$WHICH" in
  leak_kmemleak) thrice check_leak_kmemleak leak_kmemleak && ok=$((ok+1)) || fail=$((fail+1));;
  crash_confirm) check_crash_confirm && ok=$((ok+1)) || fail=$((fail+1));;
  all)
    thrice check_leak_kmemleak leak_kmemleak && ok=$((ok+1)) || fail=$((fail+1))
    check_crash_confirm && ok=$((ok+1)) || fail=$((fail+1));;
  *) echo "unknown runner: $WHICH" >&2; exit 2;;
esac
echo "== the lab check: passed $ok · failed $fail"
[ "$fail" = 0 ]
