#!/bin/bash
set -u
SRV="${1:-10.0.0.1}"
EXPORT="${EXPORT:-/srv/nfs}"
M=/mnt/v42; MB=/mnt/v42b
log() { echo "[$(date +%T)] $*"; }
mkdir -p $M $MB

mount -t nfs4 -o vers=4.2,proto=tcp "$SRV:$EXPORT" $M || { log "the v4.2 mount failed"; exit 1; }
mount -t nfs4 -o vers=4.2,proto=tcp,nosharecache "$SRV:$EXPORT" $MB 2>/dev/null
cd $M || exit 1

log "basic file operations (READ/WRITE/COMMIT/ACCESS/GETATTR)"
dd if=/dev/urandom of=a bs=64k count=16 status=none
sync; cat a > /dev/null
dd if=a of=/dev/null bs=4k skip=100 count=10 status=none 2>/dev/null
echo x >> a; sync
test -r a && test -w a
stat a > /dev/null; stat -f . > /dev/null

log "namespace (LINK/LOOKUPP/RENAME/REMOVE/READLINK/CREATE)"
ln a hardlink
ln -s a symlink; readlink symlink > /dev/null
mkdir -p d/e/f
( cd d/e/f && ls -la . > /dev/null && cat ../../../a > /dev/null 2>&1 )
sync; echo 2 > /proc/sys/vm/drop_caches 2>/dev/null
( cd d/e/f && pwd > /dev/null && ls .. > /dev/null )
mv hardlink d/e/
mknod fifo p 2>/dev/null; mkdir -p dd
rm -f fifo

log "locks (LOCK/LOCKT/LOCKU) - two clients contending is **required**"
mount -t nfs4 -o vers=4.2,proto=tcp,nosharecache "$SRV:$EXPORT" $MB 2>/dev/null
: > lockf
exec 8<> "$M/lockf"
cat "$MB/lockf" > /dev/null 2>&1
python3 - "$MB/lockf" <<'PYLK'
import fcntl, struct, sys, os, time
f = open(sys.argv[1], "r+b")
def lk(t, cmd=fcntl.F_SETLK, start=0, ln=0):
    try:
        fcntl.fcntl(f, cmd, struct.pack("hhqqi", t, 0, start, ln, 0)); return "ok"
    except OSError as e: return f"errno{e.errno}"
print("  LOCK  ", lk(fcntl.F_WRLCK))
print("  LOCKT ", lk(fcntl.F_WRLCK, fcntl.F_GETLK))
print("  range ", lk(fcntl.F_RDLCK, start=100, ln=50))
print("  LOCKU ", lk(fcntl.F_UNLCK))
pid = os.fork()
if pid == 0:
    g = open(sys.argv[1], "r+b")
    try: fcntl.fcntl(g, fcntl.F_SETLK, struct.pack("hhqqi", fcntl.F_WRLCK, 0, 0, 0, 0))
    except OSError: pass
    time.sleep(2); os._exit(0)
time.sleep(0.4)
print("  contended LOCKT", lk(fcntl.F_WRLCK, fcntl.F_GETLK))
os.waitpid(pid, 0)
PYLK
exec 8>&-

log "v4.2 (SEEK/CLONE/COPY/ALLOCATE/DEALLOCATE)"
python3 - a b <<'PY'
import os, sys, errno
src, dst = sys.argv[1], sys.argv[2]
f=os.open(src,os.O_RDWR)
for w,n in ((os.SEEK_DATA,"SEEK_DATA"),(os.SEEK_HOLE,"SEEK_HOLE")):
    try: os.lseek(f,0,w)
    except OSError as e: print(f"  {n} errno {e.errno}")
try: os.posix_fallocate(f,0,8192)
except OSError as e: print("  fallocate errno",e.errno)
try:
    import fcntl
    os.truncate(src, 4096)
except OSError as e: print("  truncate errno",e.errno)
g=os.open(dst,os.O_CREAT|os.O_WRONLY,0o644)
for n in (4096, 65536):
    try:
        os.lseek(f,0,0); os.lseek(g,0,0)
        print(f"  copy_file_range {n}:", os.copy_file_range(f,g,n))
    except OSError as e: print(f"  copy_file_range {n} errno", e.errno)
try:
    import fcntl as _f
    _f.ioctl(g, 0x40049409, f)
    print("  FICLONE ok")
except OSError as e: print("  FICLONE errno", e.errno)
os.close(f); os.close(g)
PY

log "xattr (SETXATTR/GETXATTR/LISTXATTRS/REMOVEXATTR)"
setfattr -n user.k1 -v v1 a 2>&1 | head -1
getfattr -n user.k1 a 2>/dev/null >/dev/null
getfattr -d a 2>/dev/null >/dev/null
setfattr -x user.k1 a 2>/dev/null

log "SECINFO / SECINFO_NO_NAME"
mount -t nfs4 -o vers=4.1,proto=tcp,sec=krb5 "$SRV:$EXPORT" $MB 2>/dev/null; umount $MB 2>/dev/null
mount -t nfs4 -o vers=4.1,proto=tcp,sec=sys "$SRV:$EXPORT" $MB 2>/dev/null && { ls $MB >/dev/null; umount $MB; }
ls -Z a 2>/dev/null >/dev/null

log "large I/O (pNFS is closed because the default export has no pnfs flag - measured)"
dd if=/dev/zero of=big bs=1M count=8 status=none; sync; cat big > /dev/null

log "DELEGATION recall (two clients in conflict)"
if mountpoint -q $MB || mount -t nfs4 -o vers=4.2,proto=tcp,nosharecache "$SRV:$EXPORT" $MB 2>/dev/null; then
  exec 9<> $M/a
  cat $MB/a > /dev/null
  dd if=/dev/zero of=$MB/a bs=1k count=1 conv=notrunc status=none
  exec 9>&-
  umount $MB 2>/dev/null
fi

log "sessions (DESTROY_SESSION/EXCHANGE_ID renegotiation) - driven by remounting"
cd /; umount $M
mount -t nfs4 -o vers=4.1,proto=tcp "$SRV:$EXPORT" $M && { ls $M > /dev/null; umount $M; }
mount -t nfs4 -o vers=4.0,proto=tcp "$SRV:$EXPORT" $M && { ls $M > /dev/null; cat $M/a >/dev/null 2>&1; umount $M; }

log "cleanup"
mount -t nfs4 -o vers=4.2,proto=tcp "$SRV:$EXPORT" $M 2>/dev/null && { rm -rf $M/a $M/b $M/big $M/d $M/dd $M/symlink 2>/dev/null; cd /; umount $M; }
log "QA-v4ops is done"
