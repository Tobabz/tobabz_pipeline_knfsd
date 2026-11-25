#!/usr/bin/env python3
import sys, json, time, os, random, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rpclib import *

DST = sys.argv[1] if len(sys.argv) > 1 else "10.0.0.1"
ARG = " ".join(sys.argv[2:])
SRC = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--src=")), None)
PRIV = "--unpriv" not in ARG
SETS = next((a.split("=", 1)[1].split(",") for a in sys.argv if a.startswith("--sets=")), None)

V6 = ":" in DST


def _ps(pset):
    return pset.replace("PA-", "PA-6", 1) if V6 else pset

results = []
skipped = []


def emit(pset, pid, payload=None, port=2049, read=True, note="", raw=None, timeout=3.0):
    t0 = time.time()
    data = raw if raw is not None else mark(payload)
    rep = one_shot(DST, data, port=port, src_ip=SRC, privileged=PRIV, read=read, timeout=timeout)
    st, n = decode_reply(rep)
    r = {"set": _ps(pset), "probe": pid, "sent": len(data), "reply": st, "reply_len": n,
         "ms": round((time.time() - t0) * 1000), "src": SRC or "default",
         "priv_port": PRIV, "note": note}
    results.append(r)
    print(json.dumps(r, ensure_ascii=False), flush=True)


PROGS = [("nfs", NFS, [2, 3, 4]), ("nfsacl", NFSACL, [2, 3]), ("nlm", NLM, [1, 3, 4])]

def _argport(flag):
    v = next((a.split("=", 1)[1] for a in sys.argv if a.startswith(flag + "=")), None)
    if v is None:
        return None
    return int(v) if v.isdigit() and int(v) > 0 else None


_FORCED_TCP, _FORCED_UDP = _argport("--nlm-tcp"), _argport("--nlm-udp")
if _FORCED_TCP or _FORCED_UDP:
    NLM_TCP, NLM_UDP = _FORCED_TCP, _FORCED_UDP
    sys.stderr.write(f"lockd ports (given): tcp={NLM_TCP} udp={NLM_UDP}\n")
elif V6:
    NLM_TCP = getaddr(DST, NLM, 4, "tcp6", SRC) or getaddr(DST, NLM, 1, "tcp6", SRC)
    NLM_UDP = getaddr(DST, NLM, 4, "udp6", SRC) or getaddr(DST, NLM, 1, "udp6", SRC)
    sys.stderr.write(f"lockd ports (looked up over v6, RPCB v3): tcp6={NLM_TCP} udp6={NLM_UDP}\n")
else:
    NLM_TCP = getport(DST, NLM, 4, "tcp", SRC) or getport(DST, NLM, 1, "tcp", SRC)
    NLM_UDP = getport(DST, NLM, 4, "udp", SRC) or getport(DST, NLM, 1, "udp", SRC)
    sys.stderr.write(f"lockd ports (looked up): tcp={NLM_TCP} udp={NLM_UDP}\n")


def emit_udp(pset, pid, payload, port, note=""):
    if port is None:
        print(json.dumps({"set": _ps(pset), "probe": pid, "reply": "no-port", "note": note}), flush=True)
        return
    t0 = time.time()
    rep = udp_one_shot(DST, payload, port, src_ip=SRC, privileged=PRIV)
    st = "no-reply" if not rep else ("ERR" if rep.startswith(b"ERR:") else f"udp-reply:{len(rep)}B")
    r = {"set": _ps(pset), "probe": pid, "proto": "udp", "port": port, "sent": len(payload),
         "reply": st, "ms": round((time.time() - t0) * 1000), "src": SRC or "default", "note": note}
    results.append(r); print(json.dumps(r, ensure_ascii=False), flush=True)


def pa_t():
    good = call(NFS, 3, 0)
    emit("PA-T", "connect-close", raw=b"", read=False, note="connect and close, nothing else")
    emit("PA-T", "marker-zero", raw=mark(b"", length=0), note="a record of length 0")
    emit("PA-T", "marker-huge", raw=struct.pack(">I", 0x80000000 | 0x7FFFFFFF) + b"\0" * 16,
         note="a 2GB marker length with a 16-byte body")
    emit("PA-T", "marker-overlong", raw=mark(good, length=len(good) + 4096),
         note="the marker is larger than the body")
    emit("PA-T", "marker-short", raw=mark(good, length=8), note="the marker is smaller than the body")
    emit("PA-T", "non-last-frag", raw=mark(good, last=False), note="only a fragment that is not the last")
    emit("PA-T", "two-frags", raw=mark(good[:20], last=False) + mark(good[20:]),
         note="split into two fragments")
    emit("PA-T", "many-frags", raw=b"".join(mark(good[i:i + 4], last=False) for i in range(0, len(good) - 4, 4)) + mark(good[-4:]),
         note="fragments of four bytes each")
    emit("PA-T", "truncated", raw=mark(good)[: len(good) // 2], note="cut off in the middle")
    emit("PA-T", "random-bytes", raw=os.urandom(64), note="random from the marker onwards")
    emit("PA-T", "zero-flood", raw=b"\0" * 256, note="256 zero bytes")
    try:
        with Conn(DST, 2049, SRC, PRIV, 5.0) as c:
            c.send_slow(mark(good), chunk=1, delay=0.005)
            st, n = decode_reply(c.recv())
        results.append({"set": _ps("PA-T"), "probe": "slow-byte", "reply": st, "note": "sent one byte at a time"})
        print(json.dumps(results[-1]), flush=True)
    except OSError as e:
        print(json.dumps({"set": _ps("PA-T"), "probe": "slow-byte", "reply": f"ERR:{e}"}), flush=True)
    conns = []
    try:
        for _ in range(32):
            conns.append(Conn(DST, 2049, SRC, PRIV, 2.0))
        note = f"{len(conns)} connections at once"
    except OSError as e:
        note = f"failed at {len(conns)}: {e}"
    finally:
        for c in conns:
            c.close()
    print(json.dumps({"set": _ps("PA-T"), "probe": "many-conns", "reply": "n/a", "note": note}), flush=True)


def pa_h():
    emit("PA-H", "msgtype-reply", call(NFS, 3, 0, msgtype=1), note="a message in the REPLY direction")
    emit("PA-H", "msgtype-bogus", call(NFS, 3, 0, msgtype=0xFFFF), note="msg_type=0xFFFF")
    emit("PA-H", "rpcvers-1", call(NFS, 3, 0, rpcvers=1), note="rpcvers=1 -> RPC_MISMATCH expected")
    emit("PA-H", "rpcvers-3", call(NFS, 3, 0, rpcvers=3), note="rpcvers=3")
    emit("PA-H", "prog-unknown", call(999999, 1, 0), note="a program that does not exist -> the PROG_UNAVAIL oracle")
    emit("PA-H", "prog-mountd", call(100005, 3, 0), note="mountd (userspace) at a kernel port")
    for name, prog, vers in PROGS:
        pt = prog_port(name)
        if pt is None:
            results.append({"set": _ps("PA-H"), "probe": f"vers-bad-{name}",
                            "reply": "PROBE-SKIPPED",
                            "note": "no port found"})
            print(json.dumps(results[-1], ensure_ascii=False), flush=True)
            continue
        emit("PA-H", f"vers-bad-{name}", call(prog, 99, 0), port=pt,
             note=f"{name} version 99 -> PROG_MISMATCH (port {pt})")
        emit("PA-H", f"proc-bad-{name}", call(prog, vers[-1], 9999), port=pt,
             note=f"{name} v{vers[-1]} proc 9999 → PROC_UNAVAIL (port {pt})")
    emit("PA-H", "hdr-truncated", raw=mark(call(NFS, 3, 0)[:16]), note="cut off inside the header")
    emit("PA-H", "hdr-empty", raw=mark(b"\0" * 4), note="the xid only")


def pa_c():
    tgt = (NFS, 3, 1)
    emit("PA-C", "auth-null", call(*tgt, credential=cred(AUTH_NULL)), note="AUTH_NULL")
    emit("PA-C", "auth-sys-normal", call(*tgt, credential=cred(AUTH_SYS, auth_sys(0, 0))),
         note="a normal AUTH_SYS")
    emit("PA-C", "auth-sys-uid-max", call(*tgt, credential=cred(AUTH_SYS, auth_sys(0xFFFFFFFF, 0xFFFFFFFF))),
         note="uid/gid = 0xFFFFFFFF")
    for n in (16, 17, 64, 1024):
        emit("PA-C", f"auth-sys-gids-{n}",
             call(*tgt, credential=cred(AUTH_SYS, auth_sys(0, 0, tuple(range(n))))),
             note=f"{n} auxiliary gids -> the groups_alloc path (the UNX_NGROUPS boundary)")
    emit("PA-C", "auth-sys-gids-lie",
         call(*tgt, credential=cred(AUTH_SYS, be32(0) + opaque(b"m") + be32(0) + be32(0) + be32(0xFFFF))),
         note="claims a gid count of 0xFFFF with no body")
    emit("PA-C", "auth-sys-machine-long",
         call(*tgt, credential=cred(AUTH_SYS, auth_sys(0, 0, (), b"A" * 300))),
         note="a 300-byte machine name (over MAX_MACHINENAME)")
    emit("PA-C", "auth-sys-truncated",
         call(*tgt, credential=cred(AUTH_SYS, b"\0\0\0\0")), note="an AUTH_SYS body cut short")
    emit("PA-C", "auth-sys-len-lie",
         call(*tgt, credential=be32(AUTH_SYS) + be32(0xFFFF) + b"\0" * 8),
         note="claims a cred length of 0xFFFF")
    emit("PA-C", "flavor-short", call(*tgt, credential=cred(AUTH_SHORT, b"\x01\x02\x03\x04")),
         note="AUTH_SHORT")
    emit("PA-C", "flavor-unknown", call(*tgt, credential=cred(0xDEAD, b"\x01\x02\x03\x04")),
         note="a flavour that does not exist")
    emit("PA-C", "auth-tls", call(NFS, 3, 0, credential=cred(AUTH_TLS)),
         note="an AUTH_TLS probe -> the STARTTLS path")
    def gss(proc, seq=0, svc=1, handle=b""):
        return cred(RPCSEC_GSS, be32(1) + be32(proc) + be32(seq) + be32(svc) + opaque(handle))
    gtgt = (NFS, 3, 0)
    emit("PA-C", "gss-init", call(*gtgt, credential=gss(1), args=opaque(b"\x60\x20" + os.urandom(30))),
         note="GSS INIT with a fake token (proc 0 - the only one svcauth_gss takes)")
    emit("PA-C", "gss-init-bigtoken", call(*gtgt, credential=gss(1), args=opaque(os.urandom(8192))),
         note="GSS INIT with an 8KB token (proc 0)")
    emit("PA-C", "gss-continue", call(*gtgt, credential=gss(2, handle=os.urandom(8))),
         note="GSS CONTINUE_INIT with a fake handle (proc 0)")
    emit("PA-C", "gss-data-fake", call(*tgt, credential=gss(0, seq=1, handle=os.urandom(8))),
         note="GSS DATA with a handle that does not exist -> an rsc cache lookup")
    emit("PA-C", "gss-destroy", call(NFS, 3, 0, credential=gss(3, handle=os.urandom(8))),
         note="GSS DESTROY (proc 0 — svcauth_gss.c:1677)")
    emit("PA-C", "gss-init-wrongproc", call(*tgt, credential=gss(1), args=opaque(os.urandom(32))),
         note="GSS INIT with proc!=0 - svcauth_gss should refuse it before proc_init")
    emit("PA-C", "gss-seq-max", call(*tgt, credential=gss(0, seq=0xFFFFFFFF, handle=os.urandom(8))),
         note="the largest seq")
    emit("PA-C", "gss-svc-bogus", call(*tgt, credential=gss(0, svc=99, handle=os.urandom(8))),
         note="service=99")
    emit("PA-C", "gss-ver-bogus",
         call(*tgt, credential=cred(RPCSEC_GSS, be32(99) + be32(0) + be32(0) + be32(1) + opaque(b""))),
         note="gss version=99")
    emit("PA-C", "verf-sys", call(*tgt, verifier=cred(AUTH_SYS, auth_sys())),
         note="AUTH_SYS in the verifier (against the protocol)")
    emit("PA-C", "verf-long", call(*tgt, verifier=cred(AUTH_NULL, b"A" * 512)),
         note="512 bytes in an AUTH_NULL verifier")


def prog_port(name):
    if name != "nlm":
        return 2049
    return NLM_TCP or None


def pa_n():
    for name, prog, vers in PROGS:
        pt = prog_port(name)
        if pt is None:
            for v in vers:
                results.append({"set": _ps("PA-N"), "probe": f"null-{name}-v{v}",
                                "reply": "PROBE-SKIPPED",
                                "note": "rpcbind had no port for it - not sending it "
                                        "to the nfsd port"})
                print(json.dumps(results[-1], ensure_ascii=False), flush=True)
            continue
        for v in vers:
            emit("PA-N", f"null-{name}-v{v}", call(prog, v, 0), port=pt,
                 note=f"{name} v{v} proc 0 (port {pt})")
    emit("PA-N", "null-nfs4-authsys",
         call(NFS, 4, 0, credential=cred(AUTH_SYS, auth_sys())), note="NULL + AUTH_SYS")


def pa_m():
    emit("PA-M", "nfs3-getattr", call(NFS, 3, 1, credential=cred(AUTH_SYS, auth_sys()),
                                      args=opaque(b"\x01" * 32)), note="a v3 GETATTR with a fake FH")
    for minor, opname, opnum in ((0, "SETCLIENTID", 35), (1, "EXCHANGE_ID", 42)):
        comp = opaque(b"") + be32(minor) + be32(1) + be32(opnum)
        emit("PA-M", f"nfs4.{minor}-{opname}", call(NFS, 4, 1, credential=cred(AUTH_SYS, auth_sys()),
                                                    args=comp), note=f"v4.{minor} COMPOUND {opname}")
    emit("PA-M", "nfs4-compound-empty",
         call(NFS, 4, 1, credential=cred(AUTH_SYS, auth_sys()), args=opaque(b"") + be32(1) + be32(0)),
         note="a COMPOUND with no ops")
    emit("PA-M", "nfs4-minor-99",
         call(NFS, 4, 1, credential=cred(AUTH_SYS, auth_sys()), args=opaque(b"") + be32(99) + be32(0)),
         note="minorversion=99")
    emit("PA-M", "nfsacl3-getacl", call(NFSACL, 3, 1, credential=cred(AUTH_SYS, auth_sys()),
                                        args=opaque(b"\x01" * 32) + be32(3)), note="NFSACL v3 GETACL")
    emit("PA-M", "nlm4-test", call(NLM, 4, 1, credential=cred(AUTH_SYS, auth_sys()),
                                   args=opaque(b"ck") + be32(0) + opaque(b"c") + be32(0) + opaque(b"\x01" * 32)
                                        + be32(0) + be32(0) + be32(0) + be32(0)),
         note="NLM4 TEST", port=NLM_TCP or 2049)


def _nlm_tables():
    for d in ("/tmp/xdrtab",
              os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                           "2_LLM_Harness_Seed_Generator", "out", "xdr")):
        f = os.path.join(d, "nlm.json")
        if not os.path.exists(f):
            continue
        try:
            sys.path.insert(0, "/tmp")
            import xdr as _x
            return _x.Tables(f)
        except Exception:
            return None
    return None


def _nlm_fill(T, prog, proc, fh, caller):
    out = {}
    for path, spec in T.arg_paths(prog, proc).items():
        leaf = path.split(".")[-1]
        if leaf == "cookie":
            out[path] = os.urandom(8)
        elif leaf in ("caller_name", "name"):
            out[path] = caller
        elif leaf == "fh":
            out[path] = fh
        elif leaf == "oh":
            out[path] = b"pa-probe"
        elif leaf == "private":
            out[path] = b"\0" * spec.get("size", 16)
        elif spec["kind"] == "enum":
            out[path] = sorted(spec["domain"], key=lambda k: spec["domain"][k])[0]
        elif spec["kind"] == "builtin":
            out[path] = False if spec.get("type") == "bool" else 0
        elif spec["kind"] == "string":
            out[path] = caller
        else:
            out[path] = b""
    return T.build_args(prog, proc, out)[1]


CB_WHY = {
    "GRANTED": "is_callback (fs/lockd/svc.c:500) and lockd_authenticate:519,521 return "
               "SVC_OK without svc_set_client. No privilege check - an unauthenticated remote peer "
               "gets as far as pc_func",
    "GRANTED_MSG": "is_callback. The MSG variant with no reply. No privilege check",
    "SM_NOTIFY": "is_callback, but nlm_privileged_requester (fs/lockd/lockd.h:404) requires "
                 "a privileged port AND ipv4_is_loopback (:368). Remotely only the entry is reached "
                 "and the body cannot run. A loopback source on a non-loopback device is dropped as "
                 "martian by the IP layer (net/ipv4/route.c:2245, route_localnet=0), so faking it fails too",
}


def pa_cb():
    T = _nlm_tables()
    if T is None:
        emit("PA-CB", "SET-SKIPPED", raw=b"", read=False,
             note="S2's nlm table is missing - run 2_/bin/gen_tables.sh first. "
                  "XDR is not assembled by hand")
        skipped.append("PA-CB: no nlm table")
        return
    fh = b"\x01" * 32
    caller = b"pa-probe-host"
    port = NLM_TCP or 2049
    for prog, vers in (("nlm3", 3), ("nlm4", 4)):
        for proc in ("GRANTED", "GRANTED_MSG", "SM_NOTIFY"):
            try:
                _p, _v, real, argt, _r = T.proc(prog, proc)
                body = T.encode(argt, _nlm_fill(T, prog, proc, fh, caller)) if argt else b""
            except Exception as e:
                emit("PA-CB", f"{prog}-{proc.lower()}", raw=b"", read=False,
                     note=f"encoding failed: {type(e).__name__}: {e}")
                continue
            emit("PA-CB", f"{prog}-{proc.lower()}",
                 call(NLM, vers, real, credential=cred(AUTH_SYS, auth_sys()), args=body),
                 port=port, read=(proc != "GRANTED_MSG"),
                 note=f"NLM v{vers} {proc} proc={real} — {CB_WHY[proc]}")


def pa_udp():
    for v in (1, 3, 4):
        emit_udp("PA-UDP", f"nlm-null-v{v}", call(NLM, v, 0), NLM_UDP, note=f"NLM v{v} NULL over UDP")
    emit_udp("PA-UDP", "nlm-bad-proc", call(NLM, 4, 9999), NLM_UDP, note="a proc that does not exist")
    emit_udp("PA-UDP", "nlm-authsys-gids",
             call(NLM, 4, 1, credential=cred(AUTH_SYS, auth_sys(0, 0, tuple(range(64))))),
             NLM_UDP, note="UDP with 64 gids")
    emit_udp("PA-UDP", "nlm-truncated", call(NLM, 4, 1)[:20], NLM_UDP, note="a request cut short")
    emit_udp("PA-UDP", "nlm-oversize", call(NLM, 4, 1) + b"A" * 60000, NLM_UDP, note="a 60KB datagram")
    emit_udp("PA-UDP", "nfsd-udp-2049", call(NFS, 3, 0), 2049, note="nfsd over UDP - it should be closed")


SETMAP = {"PA-T": pa_t, "PA-H": pa_h, "PA-C": pa_c, "PA-N": pa_n, "PA-M": pa_m,
          "PA-CB": pa_cb, "PA-UDP": pa_udp}

if __name__ == "__main__":
    for name, fn in SETMAP.items():
        if SETS and name not in SETS:
            continue
        try:
            fn()
        except Exception as e:
            print(json.dumps({"set": name, "probe": "SET-ERROR",
                              "reply": f"{type(e).__name__}: {e}"}), flush=True)
            skipped.append(f"{name}: {type(e).__name__}: {e}")
    sys.stderr.write(f"\n{len(results)} probes in total\n")
    if SETS and not results:
        skipped.append(f"not one of the requested sets {SETS} ran")
    if skipped:
        for x in skipped:
            sys.stderr.write(f"!! {x}\n")
        sys.exit(1)
