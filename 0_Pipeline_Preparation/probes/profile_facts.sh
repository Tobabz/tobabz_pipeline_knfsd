#!/bin/bash
set -uo pipefail
: "${PREP:?PREP is needed}"
export LAB_KERNEL="${1:-gcov}"
. "$PREP/probes/labssh.sh"
OUT="$PREP/evidence/profile_facts.json"

srv_in 'python3 -' <<'PYEOF' > "$OUT.tmp" || { echo "could not run it in the guest"; exit 1; }
# -*- coding: utf-8 -*-
import json, subprocess, time

def run(cmd):
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=25)
        return (p.stdout + p.stderr).strip()[:600]
    except Exception as e:
        return f"<{e}>"

CHECKS = {
    "needs_ipsec_sa": (
        "sudo -n ip xfrm state | wc -l; sudo -n ip xfrm policy | wc -l",
        lambda o: o.split() == ["0", "0"]),
    "needs_bpf_attach": (
        "( bpftool prog show 2>/dev/null || echo NO_BPFTOOL ) | grep -cE '^[0-9]+:' ; "
        "ls /sys/fs/bpf 2>/dev/null | wc -l",
        lambda o: o.split()[:2] == ["0", "0"]),
    "needs_ktls": (
        "cat /etc/exports ; sudo -n exportfs -v 2>&1 | head -5 ; "
        "echo TLSHD=$(systemctl is-active tlshd 2>&1 | head -1) ; "
        "echo TLSHDBIN=$(command -v tlshd || echo none)",
        lambda o: "xprtsec=" not in o and "TLSHDBIN=none" in o
        and "no_subtree_check" in o),
    "needs_cluster_fs": (
        "findmnt -no FSTYPE,SOURCE -T /srv/nfs 2>&1 ; "
        "echo DLM=$(lsmod | grep -cE '^(dlm|gfs2|ocfs2)') ; "
        "echo DLMFS=$(test -d /sys/kernel/dlm && echo yes || echo no)",
        lambda o: "DLM=0" in o and "DLMFS=no" in o
        and not any(f in o for f in ("gfs2", "ocfs2"))),
    "needs_overlay_export": (
        "findmnt -no FSTYPE -T /srv/nfs 2>&1 ; cat /etc/exports ; "
        "sudo -n exportfs -v 2>&1 | head -5",
        lambda o: "overlay" not in o and "no_subtree_check" in o
        and "subtree_check" not in o.replace("no_subtree_check", "")),
    "needs_tunnel": (
        "ip -d link show | grep -cE 'vxlan|gretap|\bgre\b|l2tp|geneve|ipip|sit' ; "
        "ip -br link show | wc -l",
        lambda o: o.split()[:1] == ["0"]),
    "needs_sysctl": (
        "sysctl net.ipv6.flowlabel_reflect net.ipv4.tcp_syncookies "
        "net.core.bpf_jit_enable 2>&1",
        lambda o: "flowlabel_reflect = 0" in o),
    "needs_reexport": (
        "findmnt -t nfs,nfs4,nfs3 -n 2>&1 | wc -l ; "
        "grep -cE ' nfs[34]? ' /proc/mounts",
        lambda o: o.split()[:2] == ["0", "0"]),
    "needs_local_sniffer": (
        "tail -n +2 /proc/net/packet | awk '{print $4}' | "
        "grep -cE '^0*(3|800)$' ; tail -n +2 /proc/net/packet ; "
        "sudo -n ss -0 -a -p 2>/dev/null | tail -n +2",
        lambda o: o.split()[:1] == ["0"]),
}

facts = {}
for k, (cmd, absent) in CHECKS.items():
    out = run(cmd)
    try:
        ab = bool(absent(out))
    except Exception:
        ab = False
    facts[k] = {"how": cmd, "out": out, "absent": ab}

print(json.dumps({
    "measured": time.strftime("%Y-%m-%dT%H:%M:%S"),
    "kernel": run("uname -r"),
    "_why": "the measured basis of the off_profile decision. Only absent=true is a basis for "
            "'off profile' - false, or a key that is not there, means 'needs checking'.",
    "packages": run("dpkg -l 2>/dev/null | awk '$1==\"ii\"{print $2}' | "
                    "grep -E 'nfs|rpc|krb|tls|bpf|strongswan|ipsec|selinux|"
                    "netlabel|gfs2|dlm|openvswitch' | tr '\n' ' '"),
    "exports": run("cat /etc/exports; echo ---; exportfs -v"),
    "mounts": run("findmnt -no TARGET,FSTYPE -T /srv/nfs 2>&1; "
                  "grep -cE ' (nfs[34]?|overlay|gfs2|ocfs2) ' /proc/mounts"),
    "links": run("ip -br link show"),
    "facts": facts,
}, ensure_ascii=False, indent=1))
PYEOF

python3 -c "import json,sys;json.load(open('$OUT.tmp'));print('measured facts ok')" \
  && mv "$OUT.tmp" "$OUT" || { echo "the JSON is broken"; head -20 "$OUT.tmp"; exit 1; }
