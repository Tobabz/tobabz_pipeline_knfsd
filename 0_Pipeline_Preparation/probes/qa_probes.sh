#!/bin/bash
set -uo pipefail
SRV="${1:-10.0.0.1}"; shift || true
FAIL=0
EXPORT="${EXPORT:-/srv/nfs}"
SETS="${*:-v3 acl nlm v41 async multi}"
M3=/mnt/v3; M41=/mnt/v41; M41B=/mnt/v41b
log() { echo "[$(date +%T)] $*"; }
has() { [[ " $SETS " == *" $1 "* ]]; }

mkdir -p $M3 $M41 $M41B

if has v3; then
  log "QA-v3 mount"
  mount -t nfs -o vers=3,proto=tcp,nolock "$SRV:$EXPORT" $M3 && {
    cd $M3
    for i in 1 2 3; do
      dd if=/dev/urandom of=f$i bs=4k count=4 status=none
      cat f$i > /dev/null; ls -la > /dev/null; stat f$i > /dev/null
      mkdir -p d$i; mv f$i d$i/; ln -sf d$i/f$i s$i; readlink s$i > /dev/null
      touch -d '2020-01-01' d$i/f$i; chmod 600 d$i/f$i; chown 0:0 d$i/f$i 2>/dev/null
      truncate -s 100000 d$i/f$i; dd if=/dev/zero of=d$i/f$i bs=1 count=1 seek=99999 conv=notrunc status=none
      df -h . > /dev/null; sync
    done
    mkdir -p big; for i in $(seq 1 200); do : > big/e$i; done; ls -la big > /dev/null
    rm -rf d1 d2 d3 s1 s2 s3 big; cd /; umount $M3
  } || { log "the QA-v3 set failed (mount or cleanup)"; FAIL=1; }
fi

if has acl; then
  log "QA-ACL"
  mount -t nfs -o vers=3,proto=tcp,nolock "$SRV:$EXPORT" $M3 && {
    : > $M3/aclf
    getfacl $M3/aclf > /dev/null 2>&1
    setfacl -m u:1000:rw $M3/aclf 2>/dev/null
    setfacl -m 'd:u:1000:rwx' $M3 2>/dev/null
    getfacl -d $M3 > /dev/null 2>&1
    setfacl -b $M3/aclf 2>/dev/null; rm -f $M3/aclf; umount $M3
  } || { log "the QA-ACL set failed (mount or cleanup)"; FAIL=1; }
fi

if has nlm; then
  log "QA-NLM"
  mount -t nfs -o vers=3,proto=tcp,lock "$SRV:$EXPORT" $M3 && {
    : > $M3/lockf
    python3 - "$M3/lockf" <<'PY'
import fcntl, struct, sys, os, time
p = sys.argv[1]
f = open(p, "r+b")
def lk(t, start=0, ln=0, cmd=fcntl.F_SETLK):
    d = struct.pack("hhqqi", t, 0, start, ln, 0)
    try: fcntl.fcntl(f, cmd, d); return "ok"
    except OSError as e: return f"err:{e.errno}"
print("wrlock      ", lk(fcntl.F_WRLCK))
print("getlk       ", lk(fcntl.F_WRLCK, cmd=fcntl.F_GETLK))
print("rdlock range", lk(fcntl.F_RDLCK, 100, 50))
print("unlock range", lk(fcntl.F_UNLCK, 100, 50))
print("unlock all  ", lk(fcntl.F_UNLCK))
pid = os.fork()
if pid == 0:
    g = open(p, "r+b"); lk2 = struct.pack("hhqqi", fcntl.F_WRLCK, 0, 0, 0, 0)
    try: fcntl.fcntl(g, fcntl.F_SETLK, lk2); time.sleep(3)
    except OSError: pass
    os._exit(0)
time.sleep(0.5)
import signal
signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(OSError("timeout")))
signal.alarm(2)
try: print("blocking    ", lk(fcntl.F_WRLCK, cmd=fcntl.F_SETLKW))
except OSError as e: print("blocking     interrupted:", e)
signal.alarm(0); os.waitpid(pid, 0)
PY
    rm -f $M3/lockf; umount $M3
  } || { log "the QA-NLM set failed (mount or cleanup)"; FAIL=1; }
fi

if has v41; then
  log "QA-v41"
  mount -t nfs4 -o vers=4.1,proto=tcp "$SRV:$EXPORT" $M41 && {
    cd $M41
    dd if=/dev/urandom of=g1 bs=8k count=8 status=none
    cat g1 > /dev/null; stat g1 > /dev/null
    python3 - "$M41/g1" <<'PY'
import fcntl, struct, sys
f = open(sys.argv[1], "r+b")
for t in (fcntl.F_WRLCK, fcntl.F_RDLCK, fcntl.F_UNLCK):
    try: fcntl.fcntl(f, fcntl.F_SETLK, struct.pack("hhqqi", t, 0, 0, 0, 0))
    except OSError as e: print("lock", t, "err", e.errno)
f.write(b"x"*100); f.flush()
PY
    setfattr -n user.k -v v g1 2>/dev/null; getfattr -n user.k g1 2>/dev/null >/dev/null
    cp --reflink=never g1 g2 2>/dev/null
    mkdir -p dd; mv g2 dd/ 2>/dev/null; ls -la dd > /dev/null
    rm -rf dd g1; cd /; umount $M41
  } || { log "the QA-v41 set failed (mount or cleanup)"; FAIL=1; }
fi

if has async; then
  log "QA-async (includes a 90 s lease wait - this takes a while)"
  mount -t nfs4 -o vers=4.1,proto=tcp "$SRV:$EXPORT" $M41 && \
  mount -t nfs4 -o vers=4.1,proto=tcp,nosharecache "$SRV:$EXPORT" $M41B && {
    : > $M41/dlg
    exec 9<> $M41/dlg
    cat $M41B/dlg > /dev/null
    dd if=/dev/zero of=$M41B/dlg bs=1k count=1 status=none
    exec 9>&-
    log "waiting ${ASYNC_WAIT:-100} s for the lease to expire"
    umount $M41B 2>/dev/null
    sleep "${ASYNC_WAIT:-100}"
    mount -t nfs4 -o vers=4.1,proto=tcp,nosharecache "$SRV:$EXPORT" $M41B 2>/dev/null
    umount $M41B; umount $M41
  } || { log "the QA-async set failed (mount or cleanup)"; FAIL=1; }
fi

if has v6; then
  case "$SRV" in
    \[*\]|*:*) ;;
    *) log "this is QA-6 but the server address is not IPv6: $SRV - the label and the actual transport disagree, so stopping"
       exit 2 ;;
  esac
  log "QA-6 (IPv6, server $SRV)"
  mount -t nfs -o vers=3,proto=tcp6,nolock "$SRV:$EXPORT" $M3 && {
    cd $M3
    dd if=/dev/urandom of=v6a bs=4k count=4 status=none
    cat v6a > /dev/null; ls -la > /dev/null; stat v6a > /dev/null
    mkdir -p v6d; mv v6a v6d/; ln -sf v6d/v6a v6s; readlink v6s > /dev/null
    rm -rf v6d v6s; cd /; umount $M3
  } || { log "the QA-6 v3 set failed (mount or cleanup)"; FAIL=1; }
  mount -t nfs4 -o vers=4.1,proto=tcp6 "$SRV:$EXPORT" $M41 && {
    cd $M41
    dd if=/dev/urandom of=v6b bs=8k count=4 status=none
    cat v6b > /dev/null; stat v6b > /dev/null
    python3 - "$M41/v6b" <<'PY'
import fcntl, struct, sys
f = open(sys.argv[1], "r+b")
for t in (fcntl.F_WRLCK, fcntl.F_UNLCK):
    try:
        fcntl.fcntl(f, fcntl.F_SETLK, struct.pack("hhqqi", t, 0, 0, 0, 0))
    except OSError as e:
        print("lock", t, "err", e.errno)
f.write(b"x" * 100); f.flush()
PY
    rm -f v6b; cd /; umount $M41
  } || { log "the QA-6 v4.1 set failed (mount or cleanup)"; FAIL=1; }
fi

if has multi; then
  log "QA-multi"
  mount -t nfs4 -o vers=4.1,proto=tcp "$SRV:$EXPORT" $M41 && \
  mount -t nfs4 -o vers=4.1,proto=tcp,nosharecache "$SRV:$EXPORT" $M41B && {
    ( for i in $(seq 1 50); do echo a > $M41/m$i; cat $M41/m$i >/dev/null; done ) &
    ( for i in $(seq 1 50); do echo b > $M41B/m$i; rm -f $M41B/m$i 2>/dev/null; done ) &
    wait
    rm -f $M41/m* 2>/dev/null; umount $M41B; umount $M41
  } || { log "the QA-multi set failed (mount or cleanup)"; FAIL=1; }
fi

if [ "$FAIL" -ne 0 ]; then
  log "the post-auth probes **failed** - see the set failure above"
  exit 1
fi
log "the post-auth probes are done"
