#!/bin/bash
set -uo pipefail
cd "$(dirname "$0")"
P="${PREP:-$(cd "$(dirname "$0")/.." && pwd)}"
V=$P/work/vm
IMG=${IMG:-$V/client.qcow2}
CONNECT=${CONNECT:-127.0.0.1:19000}
SSHPORT=${SSHPORT:-2223}
MEM=${MEM:-1536}
SEEDPORT=${SEEDPORT:-8001}

_cli_env="$("$P/work/venv/bin/python" - "$P/lab.json" "${CONNECT##*:}" <<'PYK'
import json, sys
lab = json.load(open(sys.argv[1]))
ks = lab["kernels"]
want = int(sys.argv[2])
for name, k in ks.items():
    for i, w in enumerate(k.get("workers") or [k]):
        if w.get("link") == want:
            print("KVAR=%s" % name)
            print("CLI_WORKER=%d" % i)
            print("CLI_TAG=%s" % w.get("tag", name))
            print("LABMAC=%s" % w["cli_mac"])
            print("CLI_VCPUS=%d" % lab["vcpus"]["client"])
            raise SystemExit(0)
sys.exit("lab.json has no kernel or worker for link port %d" % want)
PYK
)" || { echo "cannot read the client MAC from lab.json (CONNECT=$CONNECT)"; exit 1; }
eval "$_cli_env"
: "${LABMAC:?run-client.sh: could not resolve the lab NIC MAC}"
: "${CLI_VCPUS:?run-client.sh: could not resolve vcpus}"
echo "  lab NIC MAC: $LABMAC ($KVAR client · worker $CLI_WORKER/$CLI_TAG)"
CPUS=${CPUS:-$CLI_VCPUS}
echo "  vCPU: $CPUS"

[ -f "$IMG" ] || qemu-img create -f qcow2 -b "$V/resolute-cloudimg.img" -F qcow2 "$IMG" 20G >/dev/null
"$P/work/venv/bin/python" mkseed.py "${CLI_USER_DATA:-client-user-data.yaml}" nfs-client "$V/seed-client" >/dev/null \
  || { echo "could not make the cloud-init seed - see LAB_SSH_PUBKEY" >&2; exit 1; }

python3 -m http.server "$SEEDPORT" --bind 127.0.0.1 --directory "$V/seed-client" \
  > "$V/seed-client-$SEEDPORT.log" 2>&1 &
SEEDPID=$!
trap 'kill $SEEDPID 2>/dev/null' EXIT

qemu-system-x86_64 \
  -enable-kvm -cpu host -smp "$CPUS" -m "$MEM" \
  -drive file="$IMG",if=virtio,format=qcow2 \
  -netdev user,id=n1,hostfwd=tcp::$SSHPORT-:22 -device virtio-net-pci,netdev=n1 \
  -netdev socket,id=n2,connect=$CONNECT -device virtio-net-pci,netdev=n2,mac=$LABMAC \
  -smbios type=1,serial="ds=nocloud;s=http://10.0.2.2:$SEEDPORT/" \
  ${SERIAL:--nographic -serial mon:stdio}
