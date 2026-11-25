#!/bin/bash
set -uo pipefail
cd "$(dirname "$0")"
P="${PREP:-$(cd "$(dirname "$0")/.." && pwd)}"
V=$P/work/vm
KERNEL=${KERNEL:-$P/work/build/gcov/arch/x86/boot/bzImage}
IMG=${IMG:-$V/server.qcow2}
MODTAR=${MODTAR:-$V/modules.tar.gz}
SSHPORT=${SSHPORT:-2222}
LINKPORT=${LINKPORT:-19000}
MEM=${MEM:-2560}
SEEDPORT=${SEEDPORT:-8000}

[ -f "$KERNEL" ] || { echo "no kernel: $KERNEL"; exit 1; }

KVAR=gcov
case "$KERNEL" in */kasan/*) KVAR=kasan ;; */kcsan/*) KVAR=kcsan ;; esac

_srv_env="$("$P/work/venv/bin/python" - "$P/lab.json" "$KVAR" "${LAB_WORKER:-0}" <<'PYK'
import json, sys
lab = json.load(open(sys.argv[1]))
k = lab["kernels"][sys.argv[2]]
ws = k.get("workers") or [k]
i = int(sys.argv[3])
if not (0 <= i < len(ws)):
    raise SystemExit(f"worker number {i} is out of range - {sys.argv[2]} has {len(ws)}")
w = ws[i]
extra = "".join(" " + x for x in (k.get("cmdline_extra") or []))
print("EXTRA_CMDLINE=%r" % extra)
print("LABMAC=%s" % w["srv_mac"])
print("SRV_VCPUS=%d" % lab["vcpus"]["server"])
PYK
)" || { echo "cannot read the $KVAR settings from lab.json"; exit 1; }
eval "$_srv_env"
: "${LABMAC:?run-server.sh: could not resolve the lab NIC MAC}"
: "${SRV_VCPUS:?run-server.sh: could not resolve vcpus}"
[ -n "$EXTRA_CMDLINE" ] && echo "  extra command line:$EXTRA_CMDLINE"
echo "  lab NIC MAC: $LABMAC ($KVAR server)"
CPUS=${CPUS:-$SRV_VCPUS}
[ "$CPUS" = "$SRV_VCPUS" ] || echo "  warning: CPUS=$CPUS overrode the $SRV_VCPUS in lab.json - this run disagrees with the stamp"
echo "  vCPU: $CPUS"
[ -f "$MODTAR" ] || { echo "no module tarball: $MODTAR"; exit 1; }
[ -f "$IMG" ] || qemu-img create -f qcow2 -b "$V/resolute-cloudimg.img" -F qcow2 "$IMG" 20G >/dev/null
"$P/work/venv/bin/python" mkseed.py "${SRV_USER_DATA:-server-user-data.yaml}" nfs-server "$V/seed-server" >/dev/null \
  || { echo "could not make the cloud-init seed - see LAB_SSH_PUBKEY" >&2; exit 1; }

python3 -m http.server "$SEEDPORT" --bind 127.0.0.1 --directory "$V/seed-server" \
  > "$V/seed-server-$SEEDPORT.log" 2>&1 &
SEEDPID=$!
trap 'kill $SEEDPID 2>/dev/null' EXIT


qemu-system-x86_64 \
  -enable-kvm -cpu host -smp "$CPUS" -m "$MEM" \
  -kernel "$KERNEL" \
  -append "root=/dev/vda1 rw console=ttyS0 net.ifnames=0 biosdevname=0 nokaslr systemd.mask=boot-efi.mount systemd.mask=multipathd.service$EXTRA_CMDLINE ds=nocloud;s=http://10.0.2.2:$SEEDPORT/" \
  -drive file="$IMG",if=virtio,format=qcow2 \
  -drive file="$MODTAR",if=virtio,format=raw,readonly=on \
  -netdev user,id=n1,hostfwd=tcp::$SSHPORT-:22 -device virtio-net-pci,netdev=n1 \
  -netdev socket,id=n2,listen=:$LINKPORT -device virtio-net-pci,netdev=n2,mac=$LABMAC \
  ${SERIAL:--nographic -serial mon:stdio}
