#!/bin/bash
set -uo pipefail
SRV="${1:?server}"; EXPORT="${2:?export}"; MODE="${3:?nlm, nfs3, nfs4}"
M3=/mnt/s0-v3; M4=/mnt/s0-v4; M4B=/mnt/s0-v4b
mkdir -p "$M3" "$M4" "$M4B"
log() { echo "[$(date +%T)] $*"; }

case "$MODE" in
  nlm)
    VERSION="${4:?NLM version}"
    mount -t nfs -o vers=3,proto=tcp,lock "$SRV:$EXPORT" "$M3"
    : > "$M3/s0-nlm-file"
    chmod 666 "$M3/s0-nlm-file"
    rm -f /tmp/s0-nlm.ready /tmp/s0-nlm.release
    python3 - "$M3/s0-nlm-file" <<'PY' &
import fcntl, os, pathlib, sys, time
with open(sys.argv[1], "r+b") as f:
    fcntl.lockf(f, fcntl.LOCK_EX)
    pathlib.Path("/tmp/s0-nlm.ready").touch()
    while not pathlib.Path("/tmp/s0-nlm.release").exists():
        time.sleep(0.05)
PY
    HOLDER=$!
    for _ in $(seq 1 200); do
      [ -e /tmp/s0-nlm.ready ] && break
      sleep 0.05
    done
    if [ ! -e /tmp/s0-nlm.ready ]; then
      echo "the kernel NLM holder did not become ready" >&2
      touch /tmp/s0-nlm.release
      kill "$HOLDER" 2>/dev/null || true
      wait "$HOLDER" 2>/dev/null || true
      umount "$M3" 2>/dev/null || true
      exit 1
    fi
    cd /tmp
    set +e
    python3 s0_scenarios.py nlm "$SRV" "$EXPORT" "$VERSION" s0-nlm-file \
      --release /tmp/s0-nlm.release
    SCENARIO_RC=$?
    set -e
    touch /tmp/s0-nlm.release
    wait "$HOLDER"
    umount "$M3"
    rm -f /tmp/s0-nlm.ready /tmp/s0-nlm.release
    [ "$SCENARIO_RC" -eq 0 ] || exit "$SCENARIO_RC"
    ;;
  nfs3)
    mount -t nfs -o vers=3,proto=tcp,nolock "$SRV:$EXPORT" "$M3"
    mkdir -p "$M3/s0-dir"
    for i in $(seq 1 256); do printf x > "$M3/s0-dir/e$i"; done
    for mode in 000 111 222 444 555 600 644 666 700 755 777; do
      chmod "$mode" "$M3/s0-dir/e1"
      sudo -u nobody test -r "$M3/s0-dir/e1" || true
      sudo -u nobody test -w "$M3/s0-dir/e1" || true
      sudo -u nobody test -x "$M3/s0-dir/e1" || true
    done
    setfacl -b "$M3/s0-dir/e1" 2>/dev/null || true
    setfacl -m u:1000:rwx,g:1000:r-x,m::rwx "$M3/s0-dir/e1" 2>/dev/null || true
    getfacl "$M3/s0-dir/e1" >/dev/null 2>&1 || true
    setfacl -m d:u:1000:rwx,d:g:1000:r-x "$M3/s0-dir" 2>/dev/null || true
    getfacl -d "$M3/s0-dir" >/dev/null 2>&1 || true
    find "$M3/s0-dir" -maxdepth 1 -type f -printf '%f\n' >/dev/null
    python3 - "$M3/s0-dir" <<'PY'
import os, sys
p=sys.argv[1]
for _ in range(8):
    with os.scandir(p) as it:
        for ent in it:
            ent.stat(follow_symlinks=False)
PY
    umount "$M3"
    cd /tmp
    python3 s0_scenarios.py nfs3 "$SRV" "$EXPORT"
    ;;
  nfs4)
    mount -t nfs4 -o vers=4.2,proto=tcp "$SRV:$EXPORT" "$M4"
    mount -t nfs4 -o vers=4.2,proto=tcp,nosharecache "$SRV:$EXPORT" "$M4B"
    mkdir -p "$M4/s0-v4-dir"
    : > "$M4/s0-v4-dir/acl-owner"
    for who in 0:0 65534:65534 1000:1000; do
      chown "$who" "$M4/s0-v4-dir/acl-owner" 2>/dev/null || true
      stat "$M4/s0-v4-dir/acl-owner" >/dev/null
      ls -l "$M4/s0-v4-dir/acl-owner" >/dev/null
    done
    setfacl -b "$M4/s0-v4-dir/acl-owner" 2>/dev/null || true
    setfacl -m u:1000:rwx,g:1000:r-x,m::rwx "$M4/s0-v4-dir/acl-owner" 2>/dev/null || true
    getfacl "$M4/s0-v4-dir/acl-owner" >/dev/null 2>&1 || true
    setfacl -m d:u:1000:rwx,d:g:1000:r-x "$M4/s0-v4-dir" 2>/dev/null || true
    getfacl -d "$M4/s0-v4-dir" >/dev/null 2>&1 || true
    cd /tmp
    python3 s0_scenarios.py nfs4attrs "$SRV" "$EXPORT" \
      s0-v4-dir/acl-owner
    exec 8<> "$M4/s0-v4-dir/acl-owner"
    cat "$M4B/s0-v4-dir/acl-owner" >/dev/null
    printf recall > "$M4B/s0-v4-dir/acl-owner"
    exec 8>&-
    rm -rf "$M4/s0-v4-dir"
    umount "$M4B"; umount "$M4"
    ;;
  *) echo "unknown mode: $MODE" >&2; exit 2 ;;
esac
log "$MODE done"
