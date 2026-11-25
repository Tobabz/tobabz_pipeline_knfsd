#!/bin/bash
LK_K=/sys/kernel/debug/kmemleak

lk_objects() {
  grep -c '^unreferenced object' "$1" 2>/dev/null || true
}

lk_scan2() {
  sleep "${LEAK_WAIT:-7}"
  srv "sudo bash -c 'echo scan > $LK_K; sleep 1; cat $LK_K'" </dev/null \
    > "$1.scan0.txt" 2>/dev/null
  sleep "${LEAK_GAP:-3}"
  srv "sudo bash -c 'echo scan > $LK_K; sleep 1; cat $LK_K'" </dev/null \
    > "$1.scan1.txt" 2>/dev/null
  sleep "${LEAK_GAP:-3}"
  srv "sudo bash -c 'echo scan > $LK_K; sleep 1; cat $LK_K'" </dev/null \
    > "$1.scan2.txt" 2>/dev/null
}

lk_inscope() {
  grep -c -E 'nfsd|lockd|sunrpc|svc_|nfs4|nlm' "$1" 2>/dev/null || true
}

lk_positive() {
  LK_WHY=""; LK_N1=0; LK_N2=0; LK_NT=0; LK_MOD=""
  local KO="$PREP/work/kmod/${LAB_WORKER_TAG:-$KERNEL}/kmemleak-test.ko"
  [ -f "$KO" ] || {
    LK_WHY="the positive control module is missing ($KO) - run bin/build_kmemleak_test.sh ${KERNEL} first"
    return 2; }
  LK_MOD="sha256:$(sha256sum "$KO" | cut -c1-16)"
  srv "sudo test -e $LK_K" </dev/null >/dev/null 2>&1 || {
    LK_WHY="$LK_K is missing (this kernel has no DEBUG_KMEMLEAK - checked with sudo)"
    return 2; }

  srv "sudo bash -c 'echo clear > $LK_K'" </dev/null >/dev/null 2>&1
  lk_scan2 "$1.nt"
  LK_NT_ALL=$(lk_objects "$1.nt.scan2.txt")
  LK_NT=$(lk_inscope "$1.nt.scan2.txt")
  echo "  no traffic: ${LK_NT_ALL:-0} in scan2 (of those, ${LK_NT:-0} in scope)"

  srv "sudo bash -c 'echo clear > $LK_K'" </dev/null >/dev/null 2>&1
  srv "cat > /tmp/kmemleak-test.ko" < "$KO" >/dev/null 2>&1 || {
    LK_WHY="could not upload the module to the guest"; return 1; }
  local out
  out=$(srv "sudo insmod /tmp/kmemleak-test.ko 2>&1; echo rc=\$?" </dev/null 2>&1)
  case "$out" in
    *rc=0*) ;;
    *) LK_WHY="insmod refused it: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
       return 1;;
  esac
  lk_scan2 "$1.pos"
  LK_N1=$(lk_objects "$1.pos.scan1.txt")
  LK_N2=$(lk_objects "$1.pos.scan2.txt")
  echo "  the positive control: scan1 ${LK_N1:-0} · scan2 ${LK_N2:-0} (the module $LK_MOD)"

  bash "$PREP/vm/run-lab.sh" recycle "${LAB_WORKER_TAG:-$KERNEL}" \
    >/dev/null 2>&1 || true

  if [ "${LK_N1:-0}" -ge 1 ] && [ "${LK_N2:-0}" -ge 1 ] && [ "${LK_NT:-0}" = 0 ]; then
    return 0
  fi
  LK_WHY="positive ${LK_N1:-0}/${LK_N2:-0} · no traffic ${LK_NT:-0} - "
  if [ "${LK_NT:-0}" != 0 ]; then
    LK_WHY="$LK_WHY objects were left under no traffic too (that oracle cannot tell it)"
  else
    LK_WHY="$LK_WHY it was leaked on purpose but kmemleak did not see it in both scans"
  fi
  return 1
}
