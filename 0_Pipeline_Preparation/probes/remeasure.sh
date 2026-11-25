#!/bin/bash
set -uo pipefail
P="${PREP:-$(cd "$(dirname "$0")/.." && pwd)}"
PREP="$P" . "$P/probes/labssh.sh"
deploy() {
  echo "## redeploying the probes"
  for f in rpclib.py pa_probes.py raw4.py qa_probes.sh qa_v4ops.sh; do
    put_cli "$P/probes/$f" /tmp/ || { echo "  !! scp failed: $f"; exit 1; }
  done
  cli 'cd /tmp && md5sum rpclib.py pa_probes.py raw4.py qa_probes.sh qa_v4ops.sh'
}

reboot_clean() {
  echo "## rebooting the server (to get clean conditions)"
  cli 'sudo umount -a -t nfs,nfs4 2>/dev/null; true'
  srv 'sudo systemctl reboot' 2>/dev/null
  sleep 20
  local i=0
  until srv 'systemctl is-active nfs-server' 2>/dev/null | grep -q active; do
    i=$((i+1)); [ $i -gt 60 ] && { echo "  !! the server did not come up within 10 minutes"; exit 1; }
    sleep 10
  done
  srv 'sudo mount -t debugfs none /sys/kernel/debug 2>/dev/null; true'
    echo "  up: $(srv 'uptime -p' 2>/dev/null)  clients: $(srv 'sudo ls /proc/fs/nfsd/clients 2>/dev/null | wc -l' 2>/dev/null | tr -d '\r')  lab-addr: $(srv 'systemctl is-active lab-addr.service' 2>/dev/null | tr -d '\r')"
}

deploy
reboot_clean
echo; echo "########## PRE ##########"
bash "$P/probes/run_e3.sh" pre
reboot_clean
echo; echo "########## POST ##########"
bash "$P/probes/run_e3.sh" post
echo; echo "########## re-measurement done ##########"
ls -la "$P/evidence/gcov"/*.tar.gz | wc -l
