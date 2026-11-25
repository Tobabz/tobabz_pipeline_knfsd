
: "${PREP:?labssh.sh: PREP is needed}"
LAB_JSON="${LAB_JSON:-$PREP/lab.json}"
LAB_KERNEL="${LAB_KERNEL:-${KERNEL:-gcov}}"
LAB_WORKER="${LAB_WORKER:-0}"

_lab_env="$(python3 - "$LAB_JSON" "$LAB_KERNEL" "$LAB_WORKER" <<'PYLS'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
g = d.get("guest") or {}
if sys.argv[2] not in (d.get("kernels") or {}):
    raise SystemExit("kernel %r is not in lab.json - the ones it knows are %s"
                     % (sys.argv[2], sorted(d.get("kernels") or {})))
k = d["kernels"][sys.argv[2]]
ws = k.get("workers") or [k]
i = int(sys.argv[3])
if not (0 <= i < len(ws)):
    raise SystemExit(f"worker number {i} is out of range - {sys.argv[2]} has {len(ws)}")
w = ws[i]
opts = g.get("ssh_opts") or []
print("LAB_SSH_OPTS=%s" % shlex.quote(" ".join(opts)))
print("LAB_GUEST=%s@%s" % (g.get("user", "p"), g.get("host", "127.0.0.1")))
print("LAB_GUEST_LAB=%s" % shlex.quote(g.get("lab_dir", "/home/p/lab")))
print("LAB_CMD_TIMEOUT=%d" % int(g.get("cmd_timeout_s") or 900))
print("LAB_SRV_SSH=%d" % w["srv_ssh"])
print("LAB_CLI_SSH=%d" % w["cli_ssh"])
print("LAB_WORKER_TAG=%s" % w.get("tag", sys.argv[2]))
print("LAB_WORKER_N=%d" % len(ws))
PYLS
)" || { echo "labssh.sh: from $LAB_JSON: cannot read the connection details of kernel $LAB_KERNEL worker $LAB_WORKER" >&2
        return 2 2>/dev/null || exit 2; }
eval "$_lab_env"
: "${LAB_SRV_SSH:?labssh.sh: could not resolve the server ssh port}"
: "${LAB_CLI_SSH:?labssh.sh: could not resolve the client ssh port}"

LAB_KEY="${LAB_KEY:-$PREP/work/vm/lab_key}"
_lab_opt=(-i "$LAB_KEY" $LAB_SSH_OPTS)

if [ -n "${LAB_MUX:-}" ]; then
  mkdir -p "$PREP/work/vm/mux"
  _lab_opt+=(-o ControlMaster=auto
             -o "ControlPath=$PREP/work/vm/mux/%r@%h:%p"
             -o ControlPersist=60)
fi

_lab_ssh() {
  local port="$1"; shift
  timeout "$LAB_CMD_TIMEOUT" ssh -n "${_lab_opt[@]}" -p "$port" "$LAB_GUEST" "$@"
}
srv() { _lab_ssh "$LAB_SRV_SSH" "$@"; }
cli() { _lab_ssh "$LAB_CLI_SSH" "$@"; }

_lab_ssh_in() {
  local port="$1"; shift
  timeout "$LAB_CMD_TIMEOUT" ssh "${_lab_opt[@]}" -p "$port" "$LAB_GUEST" "$@"
}
srv_in() { _lab_ssh_in "$LAB_SRV_SSH" "$@"; }
cli_in() { _lab_ssh_in "$LAB_CLI_SSH" "$@"; }

_lab_scp() {
  timeout "$LAB_CMD_TIMEOUT" scp -q "${_lab_opt[@]}" -P "$1" "${@:2}"
}
put_srv() { _lab_scp "$LAB_SRV_SSH" "$1" "$LAB_GUEST:$2"; }
get_srv() { _lab_scp "$LAB_SRV_SSH" "$LAB_GUEST:$1" "$2"; }
put_cli() { _lab_scp "$LAB_CLI_SSH" "$1" "$LAB_GUEST:$2"; }
get_cli() { _lab_scp "$LAB_CLI_SSH" "$LAB_GUEST:$1" "$2"; }
