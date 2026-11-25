#!/bin/bash
set -uo pipefail
P="${PREP:-$(cd "$(dirname "$0")/.." && pwd)}"
PREP="$P" . "$P/probes/labssh.sh"

REPO=${PYNFS_REPO:-https://github.com/kofemann/pynfs.git}

cli_in "bash -s" <<EOF
set -e
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  libkrb5-dev python3-dev swig python3-gssapi python3-ply python3-pip git
python3 -c 'import xdrlib3' 2>/dev/null || sudo pip3 install --break-system-packages -q xdrlib3
python3 -c 'import ply, xdrlib3' && echo "dependencies ok"
[ -d /tmp/pynfs ] || git clone -q --depth 1 $REPO /tmp/pynfs
cd /tmp/pynfs && python3 setup.py build >/dev/null 2>&1 || true
cd /tmp/pynfs/nfs4.1 && python3 testserver.py --showcodes 2>/dev/null | wc -l | xargs echo "test codes:"
EOF

echo "## checking the lab addresses (apt may have blown them away)"
cli 'sudo systemctl start lab-addr.service 2>/dev/null
IF2=$(ls /sys/class/net | grep -E "^(en|eth)" | sed -n 2p)
ip -br addr show "$IF2"
n4=$(ip -4 -o addr show "$IF2" | wc -l); n6=$(ip -6 -o addr show scope global "$IF2" | wc -l)
echo "IPv4 $n4 · IPv6 (global) $n6"
[ "$n4" -ge 3 ] && [ "$n6" -ge 2 ] || { echo "**not enough addresses** - compare with the topology in lab.json"; exit 1; }'
