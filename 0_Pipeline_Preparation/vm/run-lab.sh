#!/bin/bash
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
P="${PREP:-$(cd "$HERE/.." && pwd)}"
cd "$HERE"
V=$P/work/vm
ACT="${1:-status}"
WHICH="${2:-all}"

mapfile -t KS < <("$P/work/venv/bin/python" - "$P/lab.json" "$WHICH" "$ACT" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))["kernels"]
want, act = sys.argv[2], sys.argv[3]
names = list(d) if want == "all" else [want]
if want != "all" and want not in d:
    raise SystemExit("kernel %r is not in lab.json - the ones it knows are %s" % (want, sorted(d)))
if want == "all" and act == "up":
    _skip = sorted(n for n in names if d[n].get("lab_phase", 1) != 1)
    if _skip:
        sys.stderr.write(
            "  `up all` brings up only the labs of stage 1 - skipped: %s "
            "(name one directly to bring it up: run-lab.sh up <kernel>)\n" % ", ".join(_skip))
    names = [n for n in names if d[n].get("lab_phase", 1) == 1]
for i, n in enumerate(sorted(d)):
    if n not in names:
        continue
    k = d[n]
    on = 1 if k.get("enabled", True) else 0
    ws = k.get("workers") or [k]
    for wi, w in enumerate(ws):
        only = os.environ.get("LAB_WORKER_ONLY")
        if only not in (None, "") and wi != int(only):
            continue
        print("%s %s %s %s %s %s %s %s %s %s %s" % (
            n, w.get("tag", n), w["srv_ssh"], w["cli_ssh"], w["link"],
            k["srv_mem_mb"], w["srv_mac"], w["cli_mac"],
            8100 + i * 10 + wi * 2, wi, on))
PY
)
[ ${#KS[@]} -gt 0 ] || { echo "could not read a kernel from lab.json (asked for: $WHICH)"; exit 2; }

qpid() {
  pgrep -f "file=$1," 2>/dev/null | head -1
}

img_of() {
  local fz="$V/$1-$2.frozen.qcow2"
  if [ "${FREEZE:-0}" = 1 ]; then echo "$fz"; return 0; fi
  if [ -f "$fz" ]; then echo "$V/$1-$2.run.qcow2"; else echo "$V/$1-$2.qcow2"; fi
}

overlay_new() {
  local fz="$V/$1-$2.frozen.qcow2" ov="$V/$1-$2.run.qcow2"
  [ "${FREEZE:-0}" = 1 ] && return 0
  [ -f "$fz" ] || return 0
  rm -f "$ov"
  qemu-img create -q -f qcow2 -b "$fz" -F qcow2 "$ov" 20G \
    || { echo "  !! could not make the overlay: $ov" >&2; return 1; }
}

ensure_worker_image() {
  local role="$1" tag="$2" kernel="$3"
  [ "$tag" = "$kernel" ] && return 0
  [ ! -f "$V/$role-$tag.frozen.qcow2" ] || return 0
  [ ! -f "$V/$role-$tag.qcow2" ] || return 0
  local base="$V/$role-$kernel.frozen.qcow2"
  [ -f "$base" ] || return 0
  echo "  making the $tag worker image as a child of $(basename "$base")"
  qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$V/$role-$tag.frozen.qcow2"
}

console_keep() {
  local a="$V/console-prev/$1"
  mkdir -p "$a"
  local r
  for r in srv cli; do
    [ -f "$V/console-$r-$1.log" ] || continue
    cp -f "$V/console-$r-$1.log" "$a/$2.$r.log"
  done
  echo "  collected the consoles: $a/$2.{srv,cli}.log"
}

status() {
  for row in "${KS[@]}"; do
    set -- $row
    for r in srv cli; do
      img=$(img_of "$r" "$2")
      pid=$(qpid "$img")
      port=$([ "$r" = srv ] && echo "$3" || echo "$4")
      mac=$([ "$r" = srv ] && echo "$7" || echo "$8")
      if [ -n "$pid" ]; then st="pid $pid"; else st="down"; fi
      off=""; [ "${11}" = 1 ] || off="  (enabled=false)"
      printf '  %-6s w%-2s %-9s %-4s ssh %-5s mac %s  %s%s\n' \
        "$1" "${10}" "$2" "$r" "$port" "$mac" "$st" "$off"
    done
  done
}

down_one() {
  pid=$(qpid "$1")
  [ -n "$pid" ] || return 0
  kill $pid 2>/dev/null
  for _ in $(seq 40); do
    sleep 0.5
    qpid "$1" >/dev/null || return 0
  done
  echo "  killed: $1"
  kill -9 $(qpid "$1") 2>/dev/null
}

case "$ACT" in
status)
  status
  ;;
down)
  for row in "${KS[@]}"; do
    set -- $row
    echo "bringing down: $1 worker ${10} ($2)"
    down_one "$(img_of cli "$2")"
    down_one "$(img_of srv "$2")"
  done
  for row in "${KS[@]}"; do
    set -- $row
    pkill -f "http.server $9 " 2>/dev/null
    pkill -f "http.server $(($9 + 1)) " 2>/dev/null
  done
  status
  ;;
recycle)
  for row in "${KS[@]}"; do
    set -- $row
    TAG=$2
    ID=""; [ -f "$V/pair-$TAG.id" ] && ID="$(tr -dc 'A-Za-z0-9._-' < "$V/pair-$TAG.id")"
    KEEP=0; [ -f "$V/pair-$TAG.keep" ] && KEEP="$(tr -dc '01' < "$V/pair-$TAG.keep")"
    NAME="${ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
    echo "bringing it up again: $1 ($TAG)  the pair that just ended: ${ID:-(no name)} · overlay kept: ${KEEP:-0}"
    down_one "$(img_of cli "$TAG")"
    down_one "$(img_of srv "$TAG")"
    console_keep "$TAG" "$NAME"
    if [ -f "$V/srv-$TAG.frozen.qcow2" ] && [ "${KEEP:-0}" = 1 ]; then
      mkdir -p "$V/overlay"
      for r in srv cli; do
        [ -f "$V/$r-$TAG.run.qcow2" ] \
          && mv -f "$V/$r-$TAG.run.qcow2" "$V/overlay/$NAME.$r.qcow2"
      done
      echo "  kept the overlays: $V/overlay/$NAME.{srv,cli}.qcow2"
    fi
    rm -f "$V/pair-$TAG.id" "$V/pair-$TAG.keep"
  done
  bash "$0" up "$WHICH"
  ;;
up)
  export LAB_SSH_PUBKEY="${LAB_SSH_PUBKEY:-$V/lab_key.pub}"
  [ -f "$LAB_SSH_PUBKEY" ] || { echo "no public key: $LAB_SSH_PUBKEY" >&2; exit 2; }
  for row in "${KS[@]}"; do
    set -- $row
    K=$1; TAG=$2; SSH_S=$3; SSH_C=$4; LINK=$5; MEM_S=$6; SEED=$9; WRK=${10}; ON=${11}
    if [ "$ON" != 1 ] && [ "$WHICH" = all ]; then
      echo "skipping: $K ($TAG) - it is enabled=false in lab.json. "\
"To bring it up, name it directly with \`run-lab.sh up $K\`"
      continue
    fi
    MOD=$V/modules-$K.tar.gz
    [ -f "$MOD" ] || MOD=$V/modules.tar.gz
    if qpid "$(img_of srv "$TAG")" >/dev/null; then
      echo "$K/$TAG: already up - bring it down first"; continue
    fi
    echo "bringing up: $K worker $WRK ($TAG)  (server ssh $SSH_S / client ssh $SSH_C / link $LINK / server memory ${MEM_S}MB)"
    ensure_worker_image srv "$TAG" "$K" || continue
    ensure_worker_image cli "$TAG" "$K" || continue
    overlay_new srv "$TAG" || continue
    overlay_new cli "$TAG" || continue
    if [ -f "$V/srv-$TAG.frozen.qcow2" ]; then
      export SRV_USER_DATA="${SRV_USER_DATA:-server-user-data.frozen.yaml}"
      export CLI_USER_DATA="${CLI_USER_DATA:-client-user-data.frozen.yaml}"
    fi
    LAB_WORKER=$WRK \
    KERNEL=$P/work/build/$K/arch/x86/boot/bzImage \
    IMG=$(img_of srv "$TAG") MODTAR=$MOD SSHPORT=$SSH_S LINKPORT=$LINK \
    MEM=$MEM_S SEEDPORT=$SEED \
    SERIAL="-nographic -serial file:$V/console-srv-$TAG.log" \
      setsid bash run-server.sh > "$V/run-srv-$TAG.out" 2>&1 &
    for _ in $(seq 60); do
      sleep 1
      ss -lnt 2>/dev/null | grep -q ":$LINK " && break
    done
    ss -lnt 2>/dev/null | grep -q ":$LINK " \
      || echo "  warning: link port $LINK is not listening yet - the client connect may fail"
    IMG=$(img_of cli "$TAG") CONNECT=127.0.0.1:$LINK SSHPORT=$SSH_C \
    SEEDPORT=$((SEED + 1)) \
    SERIAL="-nographic -serial file:$V/console-cli-$TAG.log" \
      setsid bash run-client.sh > "$V/run-cli-$TAG.out" 2>&1 &
  done
  echo "waiting for the boot (until ssh answers)..."
  for row in "${KS[@]}"; do
    set -- $row
    [ "${11}" = 1 ] || [ "$WHICH" != all ] || continue
    for port in "$3" "$4"; do
      okk=no
      for _ in $(seq 120); do
        sleep 2
        if ssh -n -i "$V/lab_key" -o StrictHostKeyChecking=no \
               -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
               -o ConnectTimeout=3 -p "$port" p@127.0.0.1 true 2>/dev/null; then
          okk=yes; break
        fi
      done
      printf '  ssh %s %s\n' "$port" "$([ $okk = yes ] && echo answers || echo '**no answer**')"
    done
  done
  echo "checking the modules (are the running kernel's there)..."
  for row in "${KS[@]}"; do
    set -- $row
    [ "${11}" = 1 ] || [ "$WHICH" != all ] || continue
    [ "$1" = gcov ] && continue
    ssh -n -i "$V/lab_key" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o ConnectTimeout=5 -p "$3" p@127.0.0.1 '
      R=$(uname -r)
      if [ -d "/lib/modules/$R/kernel/fs/nfsd" ]; then
        echo "  the $R modules are there"
      else
        echo "  the $R modules are missing - unpacking them from vdb again (what is there: $(ls /lib/modules | tr "\n" " "))"
        sudo tar xzf /dev/vdb -C / || exit 1
        sudo depmod -a "$R" || exit 1
        sudo systemctl restart nfs-server 2>/dev/null || true
        sudo systemctl start nfs-mountd 2>/dev/null || true
        echo "  unpacked: $(ls -d /lib/modules/$R 2>/dev/null) · nfs-server $(systemctl is-active nfs-server)"
      fi' 2>&1 | sed 's/^/  /' \
      || echo "  !! $1 worker ${10} ($2): the modules are not in place" >&2
  done
  echo "checking the export fixtures..."
  for row in "${KS[@]}"; do
    set -- $row
    [ "${11}" = 1 ] || [ "$WHICH" != all ] || continue
    PREP="$P" LAB_WORKER="${10}" bash "$HERE/fixture.sh" "$1" \
      || echo "  !! $1 worker ${10} ($2): the fixtures are not in place - S4 stops here" >&2
  done
  status
  ;;
*)
  echo "usage: run-lab.sh {up|down|status} [gcov|kasan|kcsan|all]" >&2
  exit 2
  ;;
esac
