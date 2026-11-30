#!/usr/bin/env bash
set -uo pipefail
S4="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
export PREP
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
KERNEL="${KERNEL:-kasan}"
MODE="${1:?arm|read|clean}"
H="${2:?the harness JSON}"
W="${3:?the working file prefix}"
LAB_KERNEL="$KERNEL" LAB_KEY="$PREP/work/vm/lab_key" . "$PREP/probes/labssh.sh"
srv() { srv_in "$@"; }
T=/sys/kernel/debug/tracing
K=/sys/kernel/debug/kmemleak
P="python3 $S2/bin/probe_oracle.py"
I="python3 $S2/bin/inject_oracle.py"
mkdir -p "$(dirname "$W")"

has_probe() { $P --has "$H" >/dev/null 2>&1; }
has_leak()  { $P --has-leak "$H" >/dev/null 2>&1; }

detach() {
  srv "sudo bash -c 'echo 0 > $T/events/kprobes/enable 2>/dev/null; : > $T/kprobe_events; : > $T/trace'" </dev/null >/dev/null 2>&1
}

case "$MODE" in
arm)
  if has_probe; then
    $P --arm "$H" --kernel "$KERNEL" > "$W.kprobe.txt" 2> "$W.kprobe.why.txt" || {
      echo "  !! could not build the lines to attach:" >&2; cat "$W.kprobe.why.txt" >&2; exit 2; }
    [ -s "$W.kprobe.txt" ] || echo "  there is nothing to attach to tracefs (it is a slab observation)"
    sed -n 's/^#tracepoint://p' "$W.kprobe.txt" > "$W.tracepoint.txt"
    grep -v '^#tracepoint:' "$W.kprobe.txt" > "$W.kprobe.lines" || true
    detach
    if [ -s "$W.kprobe.lines" ]; then
      srv 'sudo cat /proc/kallsyms' </dev/null > "$W.kallsyms.txt" || exit 1
      python3 - "$W.kprobe.lines" "$W.kallsyms.txt" <<'PY' || exit 3
import pathlib, re, sys
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
mod, seen = {}, set()
for l in pathlib.Path(sys.argv[2]).read_text(errors="replace").splitlines():
    p = l.split()
    if len(p) >= 3:
        seen.add(p[2])
        if len(p) >= 4 and p[3].startswith("["):
            mod[p[2]] = p[3].strip("[]")
out, bad = [], []
for l in lines:
    if not l.strip():
        continue
    m = re.match(r"^([pr]):(\S+)\s+(\S+)(.*)$", l)
    if not m:
        out.append(l)
        continue
    sym = m.group(3)
    base = sym.split(":")[-1].split("+")[0]
    if base not in seen:
        bad.append(f"{base} is not in /proc/kallsyms - it was inlined or is static, so "
                   f"a kprobe cannot be attached (pick another function or use a tracepoint)")
        continue
    if ":" not in sym and base in mod:
        sym = f"{mod[base]}:{base}"
        print(f"  it is a module symbol - {base} -> {sym}", file=sys.stderr)
    out.append(f"{m.group(1)}:{m.group(2)} {sym}{m.group(4)}")
if bad:
    for b in bad:
        print(f"  !! {b}", file=sys.stderr)
    raise SystemExit(3)
pathlib.Path(sys.argv[1]).write_text("\n".join(out) + "\n")
PY
      srv "sudo bash -c 'cat > /tmp/bt.kprobe'" < "$W.kprobe.lines" || exit 1
      srv "sudo bash -c 'cat /tmp/bt.kprobe > $T/kprobe_events'" </dev/null || {
        echo "  !! could not attach the kprobe (the function name is missing or the expression is wrong)" >&2
        srv "sudo bash -c 'cat /tmp/bt.kprobe'" </dev/null >&2; exit 3; }
    fi
    while read -r tp; do
      [ -n "$tp" ] || continue
      sub="${tp%%:*}"; nm="${tp#*:}"
      srv "sudo bash -c 'echo 1 > $T/events/$sub/$nm/enable'" </dev/null >/dev/null 2>&1 \
        || echo "  !! could not turn the tracepoint $tp on" >&2
    done < "$W.tracepoint.txt"
    if [ -s "$W.kprobe.lines" ]; then
      srv "sudo bash -c 'echo 1 > $T/events/kprobes/enable'" </dev/null >/dev/null 2>&1 \
        || { echo "  !! could not turn kprobes enable on" >&2; exit 4; }
    fi
    srv "sudo bash -c ': > $T/trace; cat $T/kprobe_events'" \
      </dev/null > "$W.armed.txt" || exit 1
    echo "  attached the observations: $(tr '\n' ' ' < "$W.armed.txt")"
    sed 's/^/    /' "$W.kprobe.why.txt" 2>/dev/null | head -8
  fi
  if $P --slabs "$H" --kernel "$KERNEL" >/dev/null 2>&1; then
    srv 'sudo cat /proc/slabinfo' </dev/null > "$W.slab.before.txt" || exit 1
    echo "  took the slab baseline ($(wc -l < "$W.slab.before.txt") lines)"
  fi
  if has_leak; then
    srv "sudo bash -c 'echo clear > $K; cat $K'" </dev/null > "$W.leak.before.txt" || exit 1
    echo "  kmemleak clear (objects left $(grep -c '^unreferenced object' "$W.leak.before.txt" || true))"
  fi
  ;;
read)
  OBS="$W.obs.json"
  if has_probe; then
    srv "sudo bash -c 'echo 0 > $T/events/kprobes/enable 2>/dev/null; cat $T/trace'" \
      </dev/null > "$W.trace.txt" || exit 1
    echo "  trace $(grep -vc '^#' "$W.trace.txt" || true) lines"
  fi
  if $P --slabs "$H" --kernel "$KERNEL" >/dev/null 2>&1; then
    srv 'sudo cat /proc/slabinfo' </dev/null > "$W.slab.after.txt" || exit 1
  fi
  if has_leak; then
    sleep "${LEAK_WAIT:-7}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null \
      > "$W.leak.scan0.txt" 2>/dev/null || true
    sleep "${LEAK_GAP:-3}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null > "$W.leak.scan1.part" || exit 1
    mv "$W.leak.scan1.part" "$W.leak.scan1.txt"
    sleep "${LEAK_GAP:-3}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null > "$W.leak.scan2.part" || exit 1
    mv "$W.leak.scan2.part" "$W.leak.scan2.txt"
    echo "  kmemleak scan1 $(grep -c '^unreferenced object' "$W.leak.scan1.txt" || true) (diagnostic) ·" \
         "scan2 $(grep -c '^unreferenced object' "$W.leak.scan2.txt" || true) (verdict)"
  fi
  SLABS="$($P --slabs "$H" --kernel "$KERNEL" 2>/dev/null | tr '\n' ' ')"
  W="$W" SLABS="$SLABS" S2="$S2" python3 - "$OBS" <<'PY' || exit 1
import json, os, pathlib, sys
sys.path.insert(0, str(pathlib.Path(os.environ["S2"]) / "bin"))
import probe_oracle as P
w = pathlib.Path(os.environ["W"])


def T(name):
    p = pathlib.Path(f"{w}.{name}")
    return p.read_text(errors="replace") if p.is_file() else ""


names = [x for x in (os.environ.get("SLABS") or "").split() if x]
out = {"trace": T("trace.txt"), "probes": P.parse_trace(T("trace.txt"))}
out["armed"] = len([x for x in T("armed.txt").splitlines() if x.strip()])
out["armed_want"] = len([x for x in T("kprobe.lines").splitlines()
                         if x.strip()])
if names:
    out["armed_slab"] = 1 if T("slab.before.txt").strip() else 0
if names:
    out["slab_before"] = P.parse_slabinfo(T("slab.before.txt"), names)
    out["slab_after"] = P.parse_slabinfo(T("slab.after.txt"), names)
pathlib.Path(sys.argv[1]).write_text(json.dumps(out, ensure_ascii=False, indent=1))
print(f"  the observations -> {sys.argv[1]} (hits "
      f"{sum(len(v) for v in out['probes'].values())}"
      + (f", slab {out.get('slab_before')}→{out.get('slab_after')}" if names else "")
      + ")")
PY
  ;;
inject-arm)
  $I --has "$H" >/dev/null 2>&1 || { echo "  there is no inject oracle"; exit 0; }
  KERNEL="$KERNEL" $I --arm "$H" --kernel "$KERNEL" > "$W.inject.cmds" \
    2> "$W.inject.why" || {
    echo "  !! could not build the injection commands:" >&2; cat "$W.inject.why" >&2; exit 2; }
  sed 's/^/    /' "$W.inject.why" 2>/dev/null | head -4
  srv "sudo bash -c 'cat > /tmp/bt.inject'" < "$W.inject.cmds" || exit 1
  srv "sudo bash -ex /tmp/bt.inject" </dev/null > "$W.inject.out" 2>&1 || {
    echo "  !! could not set the injection up - the broken lines:" >&2
    grep -E "^\+" "$W.inject.out" | tail -2 >&2
    tail -3 "$W.inject.out" >&2; exit 3; }
  srv "sudo bash -c 'cat /sys/kernel/debug/fail_function/times 2>/dev/null;
       cat /sys/kernel/debug/fail_function/inject 2>/dev/null;
       cat /sys/kernel/debug/failslab/times 2>/dev/null'" </dev/null \
    > "$W.inject.armed.txt" 2>/dev/null || true
  echo "  set the injection up ($(tr '\n' ' ' < "$W.inject.armed.txt"))"
  ;;
inject-check)
  $I --has "$H" >/dev/null 2>&1 || exit 0
  $I --fired > "$W.inject.fired.cmds"
  srv "sudo bash -c 'cat > /tmp/bt.injfired'" < "$W.inject.fired.cmds" || exit 1
  srv "sudo bash /tmp/bt.injfired" </dev/null > "$W.inject.fired.out" 2>/dev/null || true
  W="$W" python3 - <<'PY'
import json, os, pathlib, re
w = pathlib.Path(os.environ["W"])
t = (pathlib.Path(f"{w}.inject.fired.out").read_text(errors="replace")
     if pathlib.Path(f"{w}.inject.fired.out").is_file() else "")


def num(k):
    m = re.search(rf"{k}=(-?\d+)", t)
    return int(m.group(1)) if m else None


ff, fs, hits = num("ff_times"), num("fs_times"), num("dmesg_hits")
fired = (ff == 0) or (fs == 0)
rec = {"fired": bool(fired), "ff_times": ff, "fs_times": fs,
       "dmesg_forcing_lines": hits,
       "why": ("times went down to 0 - the injection fired" if fired else
               f"times is still there (fail_function {ff} · failslab {fs}) - "
               f"**the injection did not fire**. The 'no report' of that run is not a "
               f"measurement")}
pathlib.Path(f"{w}.inject.fired.json").write_text(
    json.dumps(rec, ensure_ascii=False))
print(f"  the injection fired: {rec['fired']} (fail_function times={ff} · failslab times={fs}"
      + (f" · dmesg {hits} lines" if hits is not None else "") + ")")
PY
  ;;
inject-off)
  $I --has "$H" >/dev/null 2>&1 || exit 0
  $I --off > "$W.inject.off.cmds"
  srv "sudo bash -c 'cat > /tmp/bt.injoff'" < "$W.inject.off.cmds" || exit 1
  srv "sudo bash /tmp/bt.injoff" </dev/null >/dev/null 2>&1 || true
  LEFT=$(srv "sudo bash -c 'cat /sys/kernel/debug/fail_function/times 2>/dev/null;
          cat /sys/kernel/debug/failslab/times 2>/dev/null'" </dev/null 2>/dev/null \
         | tr -d ' \r\n')
  case "$LEFT" in
    *[1-9]*) echo "  !! the injection is still set up (times=$LEFT) - the next run would be contaminated" >&2; exit 1;;
  esac
  echo "  took the injection off (times is 0)"
  ;;
clean)
  detach
  srv "sudo bash -c 'cat $T/kprobe_events'" </dev/null > "$W.after.txt" 2>/dev/null || true
  if [ -s "$W.after.txt" ]; then
    echo "  !! observations are still attached: $(tr '\n' ' ' < "$W.after.txt")" >&2
    exit 1
  fi
  echo "  took the observations off (kprobe_events is empty)"
  ;;
*)
  echo "unknown mode: $MODE (arm|read|clean|inject-arm|inject-check|inject-off)" >&2
  exit 2;;
esac
