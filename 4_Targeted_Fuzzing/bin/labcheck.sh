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
  echo "usage: labcheck.sh <gcov|kasan|kcsan|kmsan> [leak_slab|crash_confirm|all]" >&2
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

check_leak_slab() {
  echo "== leak_slab - the positive control (holding files open to grow dentry and inode)"
  . "$S4/bin/leak_slab.sh"
  local W="$OBSDIR/labcheck.$KERNEL.slab"
  srv 'sudo pkill -f "/tmp/labcheck.slab/" || true' </dev/null >/dev/null 2>&1
  srv 'sudo rm -rf /tmp/labcheck.slab /tmp/labcheck.slab.*; mkdir -p /tmp/labcheck.slab; ls -1 /tmp/labcheck.slab | wc -l' </dev/null 2>/dev/null | sed 's/^/    the file count after emptying it: /'
  local _prev=-1 _now_f _i
  for _i in $(seq 8); do
    _now_f=$(srv "awk '\$1==\"filp\"{print \$2}' /proc/slabinfo 2>/dev/null || sudo awk '\$1==\"filp\"{print \$2}' /proc/slabinfo" </dev/null 2>/dev/null | tr -d ' \r' | head -1)
    [ -n "${_now_f:-}" ] || break
    if [ "$_prev" != -1 ]; then
      if [ "$((_prev - _now_f))" -lt 200 ] && [ "$((_now_f - _prev))" -lt 200 ]; then
        echo "    the reclaim has stopped (filp $_now_f)"
        break
      fi
    fi
    _prev="$_now_f"
    sleep 3
  done
  ls_drop
  if ! ls_read "$W.base.txt"; then
    echo "  !! could not read /proc/slabinfo (see sudo)"
    write_ev leak_slab fail "could not read slabinfo" '{}'
    return 1
  fi
  echo "  read the baseline ($(wc -l < "$W.base.txt") lines)"
  ls_hold() {
    srv "sudo rm -f /tmp/labcheck.slab/.ready_$1; sudo setsid python3 -c \"
import resource, sys, time
_s, _h = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (_h, _h))
p, n = sys.argv[1], int(sys.argv[2])
fs = [open('/tmp/labcheck.slab/%s%d' % (p, i), 'w') for i in range(n)]
open('/tmp/labcheck.slab/.ready_%s' % p, 'w').write(str(len(fs)))
time.sleep(600)
\" $1 $2 >/dev/null 2>&1 & echo ok" </dev/null >/dev/null 2>&1
    local i have=""
    for i in $(seq 150); do
      have=$(srv "cat /tmp/labcheck.slab/.ready_$1 2>/dev/null" </dev/null 2>/dev/null | tr -d ' \r\n')
      [ -n "$have" ] && break
      sleep 2
    done
    echo "    load $1: held ${have:-0}/$2 of them open (the marker)"
    [ "${have:-0}" = "$2" ]
  }
  ls_hold f 2000
  ls_read "$W.t1.txt" || true
  ls_hold g 6000
  ls_read "$W.t2.txt" || true
  ls_drop
  ls_read "$W.t3.txt" || true
  local NUM
  NUM=$(python3 - "$W" <<'PY'
import json, pathlib, sys
w = sys.argv[1]


def objs(p):
    d = {}
    try:
        t = pathlib.Path(p).read_text(errors="replace")
    except OSError:
        return d
    for line in t.split("\n"):
        f = line.split()
        if len(f) < 3 or line.startswith(("#", "slabinfo")):
            continue
        try:
            d[f[0]] = int(f[1])
        except ValueError:
            pass
    return d


b, t1, t2, t3 = (objs(f"{w}.{x}.txt") for x in ("base", "t1", "t2", "t3"))
best = None
for name in ("dentry", "inode_cache", "ext4_inode_cache", "filp",
             "kmalloc-256", "kmalloc-192"):
    if name not in b and name not in t2:
        continue
    d1 = t1.get(name, 0) - b.get(name, 0)
    d2 = t2.get(name, 0) - b.get(name, 0)
    d3 = (t3.get(name, 0) - b.get(name, 0)) if t3 else None
    if best is None or d2 > best["delta_n2"]:
        best = {"cache": name, "delta_n1": d1, "delta_n2": d2,
                "delta_after_reclaim": d3}
print(json.dumps({"read_lines": len(b), "signal": best}, ensure_ascii=False))
PY
)
  echo "  the signal read: $NUM"
  srv 'sudo pkill -f labcheck.slab; sudo rm -rf /tmp/labcheck.slab' </dev/null >/dev/null 2>&1
  local GOOD
  GOOD=$(printf '%s' "$NUM" | python3 -c "
import json, sys
d = json.load(sys.stdin)
s = d.get('signal') or {}
print(1 if (s.get('delta_n2', 0) > s.get('delta_n1', 0) > 100
            and (s.get('delta_after_reclaim') is None
                 or s['delta_after_reclaim'] > 100)) else 0)")
  if [ "$GOOD" = 1 ]; then
    echo "  (ok) read **something that grows with the repeat count and stays after a reclaim** under a known load"
    write_ev leak_slab ok "the positive control: read the cache growing from 2,000 to 8,000 open files, and it stayed after a reclaim" "$NUM"
    return 0
  fi
  echo "  !! saw no signal under a known load - the runner is not put into the pass"
  write_ev leak_slab fail "saw no signal in the positive control" "$NUM"
  return 1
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
  leak_slab)     thrice check_leak_slab leak_slab && ok=$((ok+1)) || fail=$((fail+1));;
  leak_kmemleak) thrice check_leak_kmemleak leak_kmemleak && ok=$((ok+1)) || fail=$((fail+1));;
  crash_confirm) check_crash_confirm && ok=$((ok+1)) || fail=$((fail+1));;
  all)
    thrice check_leak_slab     leak_slab     && ok=$((ok+1)) || fail=$((fail+1))
    thrice check_leak_kmemleak leak_kmemleak && ok=$((ok+1)) || fail=$((fail+1))
    check_crash_confirm && ok=$((ok+1)) || fail=$((fail+1));;
  *) echo "unknown runner: $WHICH" >&2; exit 2;;
esac
echo "== the lab check: passed $ok · failed $fail"
[ "$fail" = 0 ]
