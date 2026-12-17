#!/bin/bash
set -uo pipefail
P="${PREP:-$(cd "$(dirname "$0")/.." && pwd)}"
K="-i $P/work/vm/lab_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
LAB_JSON="${LAB_JSON:-$P/lab.json}"
eval "$(python3 - "$LAB_JSON" <<'PYLAB'
import json, sys
d = json.load(open(sys.argv[1]))
t, e, k = d["topology"], d["export"], d["kernels"]["gcov"]
print(f'LAB_SRV={t["server"]}')
print(f'LAB_IN={t["in_export"]}')
print(f'LAB_OUT={t["out_of_export"]}')
print(f'LAB_SRV6={t.get("server6", "")}')
print(f'LAB_IN6={t.get("in_export6", "")}')
print(f'LAB_OUT6={t.get("out_of_export6", "")}')
print(f'LAB_EXPORT={e["path"]}')
print(f'LAB_SRV_SSH={k["srv_ssh"]}')
print(f'LAB_CLI_SSH={k["cli_ssh"]}')
PYLAB
)" || { echo "cannot read the lab definition: $LAB_JSON" >&2; exit 2; }
S="ssh $K -p $LAB_SRV_SSH p@127.0.0.1"
C="ssh $K -p $LAB_CLI_SSH p@127.0.0.1"
srv() { $S "$@"; }
. "$P/probes/grace_wait.sh"
OUT=$P/evidence/gcov
SRV=${SRV:-$LAB_SRV}
IN_EXPORT=${IN_EXPORT:-$LAB_IN}
OUT_EXPORT=${OUT_EXPORT:-$LAB_OUT}
EXPORT=${EXPORT:-$LAB_EXPORT}
SRV6=${SRV6:-$LAB_SRV6}
IN_EXPORT6=${IN_EXPORT6:-$LAB_IN6}
OUT_EXPORT6=${OUT_EXPORT6:-$LAB_OUT6}
for _v in "$SRV6" "$IN_EXPORT6" "$OUT_EXPORT6"; do
  [ -n "$_v" ] || { echo "lab.json has no server6/in_export6/out_of_export6 - \
not skipping the IPv6 sets quietly, stopping" >&2; exit 2; }
done
MODE="${1:-all}"
mkdir -p "$OUT"

REPEATS="${REPEATS:-2}"
DRAIN="${DRAIN:-10}"
QUIESCE="${QUIESCE:-20}"
HYG="$OUT/_hygiene.json"

die() { printf "\n!! %s\n" "$*" >&2; exit 1; }

stop_timers() {
  local t stopped=""
  for t in sysstat-collect.timer sysstat-summary.timer apt-daily.timer \
           apt-daily-upgrade.timer motd-news.timer fstrim.timer man-db.timer \
           update-notifier-download.timer e2scrub_all.timer logrotate.timer \
           dpkg-db-backup.timer; do
    if $S "systemctl list-unit-files $t" </dev/null 2>/dev/null | grep -q "$t"; then
      $S "sudo systemctl stop $t" </dev/null >/dev/null 2>&1 && stopped="$stopped $t"
    fi
  done
  $S 'sudo systemctl stop sysstat.service >/dev/null 2>&1; true' </dev/null >/dev/null 2>&1
  echo "  timers stopped:${stopped:- (none)}"
  TIMERS_STOPPED="${stopped# }"
}

write_hygiene() {
  python3 - "$HYG" "$REPEATS" "$DRAIN" "$QUIESCE" "${TIMERS_STOPPED:-}" <<'PYH'
import json, sys
p, rep, dr, qu, tm = sys.argv[1:6]
json.dump({
    "_why": "the conditions of the G0 measurement. Without this, 'no reports' and 'G0 537 rows' "
            "cannot be said to hold under any particular condition",
    "repeats": int(rep), "drain_seconds": int(dr), "quiesce_seconds": int(qu),
    "timers_stopped": tm.split() if tm else [],
    "confirm_rule": "a set is the **intersection** of its repeats, the baseline is the **union (max)**, and the comparison is in calls per second",
}, open(p, "w"), ensure_ascii=False, indent=1, sort_keys=True)
print("  measurement conditions recorded ->", p)
PYH
}

preflight() {
  local n
  n=$($S 'sudo ls /proc/fs/nfsd/clients 2>/dev/null | wc -l' 2>/dev/null | tr -d '\r')
  echo "  NFSv4 clients on the server: ${n:-?}"
  [ "${n:-1}" = "0" ] || { echo "  !! clients are still there - reboot the server and run again"; exit 1; }
  $S 'sudo bash -c "mount -t debugfs none /sys/kernel/debug 2>/dev/null; test -e /sys/kernel/debug/gcov/reset"' \
    || { echo "  !! no gcov (check CONFIG_GCOV_KERNEL and debugfs)"; exit 1; }
  $C 'sudo umount -a -t nfs,nfs4 2>/dev/null; true'
  stop_timers
}

collect() {
  local label="$1"
  $S 'sudo rm -f /tmp/g.tgz' </dev/null >/dev/null 2>&1 \
    || { echo "  !! could not remove the stale /tmp/g.tgz" >&2; return 1; }
  $S 'sudo bash -c "
    T=\$(mktemp -d); G=/sys/kernel/debug/gcov
    find \$G -type d -exec mkdir -p \$T/{} \; 2>/dev/null
    find \$G -name \"*.gcda\" -exec sh -c \"cat < \\\$0 > \$T/\\\$0\" {} \; 2>/dev/null
    tar czf /tmp/g.tgz -C \$T sys; rm -rf \$T; chmod 644 /tmp/g.tgz"' </dev/null \
    || { echo "  !! tar failed on the server" >&2; return 1; }
  $S 'test -s /tmp/g.tgz' </dev/null \
    || { echo "  !! /tmp/g.tgz is missing or empty" >&2; return 1; }
  scp -q $K -P "$LAB_SRV_SSH" p@127.0.0.1:/tmp/g.tgz "$OUT/$label.tar.gz" \
    || { echo "  !! scp failed" >&2; return 1; }
  local n
  n=$(tar tzf "$OUT/$label.tar.gz" 2>/dev/null | grep -c '\.gcda$')
  [ "${n:-0}" -gt 0 ] \
    || { echo "  !! $label.tar.gz has not one .gcda in it" >&2; return 1; }
  echo "  collected ${n} .gcda files"
}

upload() {
  local n=0
  for f in pa_probes.py rpclib.py raw4.py qa_probes.sh qa_v4ops.sh \
           s0_scenarios.py qa_s0_scenarios.sh; do
    [ -f "$P/probes/$f" ] || { echo "  missing: probes/$f" >&2; return 1; }
    scp -q $K -P "$LAB_CLI_SSH" "$P/probes/$f" p@127.0.0.1:/tmp/ || return 1
    n=$((n+1))
  done
  local S2D="$P/../2_LLM_Harness_Seed_Generator"
  if [ -f "$S2D/bin/xdr.py" ] && [ -f "$S2D/out/xdr/nlm.json" ]; then
    $C "mkdir -p /tmp/xdrtab" </dev/null || return 1
    scp -q $K -P "$LAB_CLI_SSH" "$S2D/bin/xdr.py" p@127.0.0.1:/tmp/ || return 1
    scp -q $K -P "$LAB_CLI_SSH" "$S2D/out/xdr/nlm.json" p@127.0.0.1:/tmp/xdrtab/ || return 1
    n=$((n+2))
  else
    echo "  warning: S2's nlm table is missing - skipping the nlm callback probes (run bin/gen_tables.sh first)" >&2
  fi
  echo "  uploaded ${n} probe files"
  local h l r
  for f in pa_probes.py rpclib.py; do
    l=$(sha256sum "$P/probes/$f" | cut -c1-12)
    r=$($C "sha256sum /tmp/$f 2>/dev/null | cut -c1-12" </dev/null | tr -d '\r')
    [ "$l" = "$r" ] || { echo "  !! $f hash mismatch (local $l / guest $r)" >&2; return 1; }
  done
}

run_once() {
  local label="$1"; shift
  echo "=== $label"
  $S 'sudo bash -c "echo 1 > /sys/kernel/debug/gcov/reset"' </dev/null \
    || die "$label: gcov reset failed - not measuring with the previous set's coverage mixed in"
  sleep 1
  local t0 t1 rc sec
  t0=$(date +%s)
  $C "sudo bash -c '$*'" > "$OUT/$label.probe.log" 2>&1
  rc=$?
  sleep "$DRAIN"
  t1=$(date +%s)
  sec=$((t1-t0))
  collect "$label" || die "$label: gcov collection failed - no map is built without the measurement"
  python3 - "$OUT/$label.meta.json" "$label" "$rc" "$sec" "$t0" "$t1" "$DRAIN" <<'PYM'
import json, sys
p, l, rc, sec, t0, t1, dr = sys.argv[1:8]
json.dump({
    "label": l, "rc": int(rc), "seconds": int(sec),
    "t0": int(t0), "t1": int(t1), "drain_seconds": int(dr),
    "_why": "seconds = from just after the gcov reset to just before the collection. surface.py "
            "normalises to **calls per second** before subtracting the baseline - comparing a 120 s "
            "baseline with a 615 s QA-pynfs by call count makes a periodic job that ran once more in "
            "the five-times-longer window look like 'the set caused it'",
}, open(p, "w"), ensure_ascii=False, indent=1, sort_keys=True)
PYM
  echo "  rc=$rc  ${sec} s  $(du -h "$OUT/$label.tar.gz" | cut -f1)"
  if [ "$rc" -ne 0 ]; then
    [ -n "${ALLOW_PROBE_FAIL:-}" ] \
      || die "$label: the probe ended with rc=$rc. A failed measurement is not recorded as a success. \
Set ALLOW_PROBE_FAIL=1 once you have checked why (that fact stays in meta.json's rc)"
  fi
  if grep -qE 'SET-SKIPPED|SET-ERROR|mount failed' "$OUT/$label.probe.log" 2>/dev/null; then
    [ -n "${ALLOW_PROBE_FAIL:-}" ] \
      || die "$label: the probe skipped a set or ended in an exception - \
$(grep -m1 -E 'SET-SKIPPED|SET-ERROR|mount failed' "$OUT/$label.probe.log" | cut -c1-240)"
  fi
}

run_set() {
  local label="$1"; shift
  local i lbl
  for i in $(seq 1 "$REPEATS"); do
    if [ "$i" = 1 ]; then lbl="$label"; else lbl="$label.r$i"; fi
    run_once "$lbl" "$@"
    echo "  settling ${QUIESCE} s"
    sleep "$QUIESCE"
  done
}

run_s0_scenarios() {
  local v
  for v in 1 3 4; do
    run_set "S0-nlm$v" "cd /tmp && bash qa_s0_scenarios.sh $SRV $EXPORT nlm $v"
  done
  run_set S0-nfs3 "cd /tmp && bash qa_s0_scenarios.sh $SRV $EXPORT nfs3"
  run_set S0-nfs4 "cd /tmp && bash qa_s0_scenarios.sh $SRV $EXPORT nfs4"
}

if [ "$MODE" = pre ] || [ "$MODE" = all ]; then
  echo "## pre-auth (outside the export $OUT_EXPORT, from a privileged port) - this has to run before mounting"
  echo "   ${REPEATS} repeats · ${DRAIN} s wait before collecting · ${QUIESCE} s settle between sets"
  preflight
  write_hygiene
  upload || die "could not upload the probe files"

  run_set clean-baseline "sleep 120"
  for s in PA-T PA-H PA-C PA-N PA-M PA-CB PA-UDP; do
    run_set "clean-$s" "cd /tmp && python3 pa_probes.py $SRV --src=$OUT_EXPORT --sets=$s"
  done
  run_set PA-U "cd /tmp && python3 pa_probes.py $SRV --src=$OUT_EXPORT --sets=PA-H,PA-C,PA-M --unpriv"

  NLM6=$($C "cd /tmp && python3 -c '
import sys; sys.path.insert(0, \"/tmp\")
from rpclib import *
print(\"%s %s\" % (getaddr(\"$SRV6\", NLM, 4, \"tcp6\", \"$OUT_EXPORT6\"),
                  getaddr(\"$SRV6\", NLM, 4, \"udp6\", \"$OUT_EXPORT6\")))'" 2>/dev/null | tail -1)
  echo "   lockd v6 port lookup: $NLM6"
  case "$NLM6" in
    None*|*None) die "could not find the lockd port over IPv6 ($NLM6) - the v6 nlm probes \
would go to the wrong port. Not passing over it quietly" ;;
  esac
  for s in PA-T PA-H PA-C PA-N PA-UDP; do
    run_set "clean-PA-6${s#PA-}" \
      "cd /tmp && python3 pa_probes.py $SRV6 --src=$OUT_EXPORT6 --sets=$s"
  done
fi

if [ "$MODE" = post ] || [ "$MODE" = all ]; then
  echo "## post-auth (inside the export $IN_EXPORT)"
  stop_timers
  write_hygiene
  upload || die "could not upload the probe files"
  run_set post-baseline "sleep 120"
  run_set QA-v4ops "cd /tmp && EXPORT=$EXPORT bash qa_v4ops.sh $SRV"
  run_set QA-raw4 "cd /tmp && python3 raw4.py $SRV $IN_EXPORT"
  for s in v3 acl nlm v41 multi; do
    run_set "QA-$s" "cd /tmp && EXPORT=$EXPORT bash qa_probes.sh $SRV $s"
  done
  run_set QA-async "cd /tmp && EXPORT=$EXPORT bash qa_probes.sh $SRV async"
  run_set QA-6 "cd /tmp && EXPORT=$EXPORT bash qa_probes.sh '[$SRV6]' v6"
  run_set QA-pynfs "cd /tmp/pynfs/nfs4.1 && python3 testserver.py $SRV:$EXPORT --secure --maketree all"
  run_s0_scenarios
fi

if [ "$MODE" = scenarios ]; then
  echo "## additional default-profile remote-request scenarios"
  preflight
  write_hygiene
  upload || die "could not upload the probe files"
  grace_wait
  run_s0_scenarios
fi

if [ "$MODE" = basefit ]; then
  echo "## baseline fixed cost - idle windows of different lengths"
  echo "   ${REPEATS} repeats · ${DRAIN} s wait before collecting · ${QUIESCE} s settle between sets"
  stop_timers
  write_hygiene
  upload || die "could not upload the probe files"
  MOUNTED=$(cli "mount | grep -c ' type nfs' || true" 2>/dev/null | tr -d ' \r')
  echo "   NFS mounts on the client: ${MOUNTED:-?}"
  for t in 1 10 30 120; do
    run_set "basefit-t$t" "sleep $t"
  done
fi

echo; echo "done - $OUT"
