#!/usr/bin/env python3
import argparse
import datetime
import json
import os
import pathlib
import resource
import errno
import socket
import struct
import sys
import threading
import time
import traceback

HERE = pathlib.Path(__file__).resolve().parent
S3 = HERE.parent
ROOT = S3.parent
S2 = pathlib.Path(os.environ.get("S2", ROOT / "2_LLM_Harness_Seed_Generator"))
sys.path.insert(0, str(S2 / "bin"))

import lab as LABJSON
import rpclib
import seed as SD
import xdr


def peer_closed_error(exc):
    return (isinstance(exc, OSError)
            and exc.errno in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN))

LAB = LABJSON.flat()

PROGNUM = {"mount": 100005, "nlm": 100021, "nfs": 100003, "nfsacl": 100227}


def trace_mark(text):
    target = os.environ.get("S3_TRACE_MARKER") or ""
    if not target:
        return
    try:
        host, port = target.rsplit(":", 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(text.encode("utf-8")[:500], (host, int(port)))
            s.recvfrom(16)
    except (OSError, ValueError):
        pass


def now():
    return datetime.datetime.now().astimezone().isoformat()


class Lab:
    def __init__(self, server, in_export, out_of_export, export, file,
                 in_export2=None):
        self.server = server
        self.addr = {"in_export": in_export, "out_of_export": out_of_export}
        if in_export2:
            self.addr["in_export2"] = in_export2
        self.export = export
        self.file = file
        self._port = {}

    def port(self, prog, vers, proto="tcp"):
        key = (prog, vers, proto)
        if key not in self._port:
            self._port[key] = rpclib.getport(self.server, prog, vers, proto)
        p = self._port[key]
        if not p:
            raise Fail("transport_error",
                       f"rpcbind on {self.server} did not give a port for prog {prog} v{vers} {proto} "
                       f"- either it is not registered or 111 was not reached")
        return p


class Conns:
    def __init__(self, lab):
        self.lab = lab
        self._c = {}

    def get(self, name, port, src, privileged):
        key = (name, port)
        if key not in self._c:
            self._c[key] = rpclib.Conn(self.lab.server, port=port,
                                       src_ip=self.lab.addr[src],
                                       privileged=privileged, timeout=8.0)
        return self._c[key]

    def close(self):
        for c in self._c.values():
            try:
                c.close()
            except Exception:
                pass
        self._c.clear()


class Fail(Exception):
    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind


CONN_ACTIONS = ("open", "close", "reset", "reconnect",
                "listen", "await_callback", "wait")

WAIT_BUDGET_S = float(os.environ.get("WAIT_BUDGET_S", 120))
WAITED = {"spent": 0.0}


def do_wait(h, where):
    want = float(h.get("repeat") or 1)
    left = WAIT_BUDGET_S - WAITED["spent"]
    got = max(0.0, min(want, left))
    if got > 0:
        time.sleep(got)
        WAITED["spent"] += got
    return {"action": "wait", "want_s": want, "waited_s": round(got, 2),
            "budget_s": WAIT_BUDGET_S,
            **({"why": f"the total wait went over the limit of {WAIT_BUDGET_S} s - "
                       f"it stopped for only {got} s of the {want} s"} if got < want else {})}

LISTENERS = {}


def _record(sock, timeout=10.0):
    sock.settimeout(timeout)
    buf = b""
    while True:
        head = b""
        while len(head) < 4:
            d = sock.recv(4 - len(head))
            if not d:
                return buf or None
            head += d
        n = struct.unpack(">I", head)[0]
        last, ln = n & 0x80000000, n & 0x7FFFFFFF
        part = b""
        while len(part) < ln:
            d = sock.recv(ln - len(part))
            if not d:
                return None
            part += d
        buf += part
        if last:
            return buf


def _skip_auth(b, off, n=2):
    for _ in range(n):
        _flav, ln = struct.unpack(">II", b[off:off + 8])
        off += 8 + ln + ((4 - ln % 4) % 4)
    return off


def _rpc_unix(prog, vers, proc, body, timeout=5.0):
    for path in ("/var/run/rpcbind.sock", "/run/rpcbind.sock"):
        if os.path.exists(path):
            break
    else:
        return None, "there is no local socket for rpcbind"
    s_ = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s_.settimeout(timeout)
    try:
        s_.connect(path)
        msg = rpclib.call(prog, vers, proc,
                          credential=rpclib.cred(rpclib.AUTH_SYS,
                                                 rpclib.auth_sys(uid=0, gid=0,
                                                                 machine=b"lab")),
                          args=body)
        s_.sendall(rpclib.mark(msg))
        raw = _record(s_, timeout=timeout)
        if not raw or len(raw) < 24:
            return None, "rpcbind did not answer"
        off = _skip_auth(raw, 12, 1)
        acc = struct.unpack(">I", raw[off:off + 4])[0]
        if acc != 0:
            return None, f"rpcbind refused it with accept_stat {acc}"
        return raw[off + 4:], ""
    except OSError as e:
        return None, f"{type(e).__name__}: {e}"
    finally:
        try:
            s_.close()
        except OSError:
            pass


def pmap(proc, pnum, vers, port, proto=6):
    out, why = _rpc_unix(100000, 2, proc,
                         struct.pack(">IIII", pnum, vers, proto, port))
    if out is not None and len(out) >= 4 and struct.unpack(">I", out[:4])[0]:
        return True, "pmap v2"
    ua = f"0.0.0.0.{port >> 8}.{port & 0xFF}"
    body = (struct.pack(">II", pnum, vers) + rpclib.opaque(b"tcp")
            + rpclib.opaque(ua.encode()) + rpclib.opaque(b"superuser"))
    out4, why4 = _rpc_unix(100000, 4, proc, body)
    if out4 is not None and len(out4) >= 4 and struct.unpack(">I", out4[:4])[0]:
        return True, "rpcbind v4"
    return False, f"v2: {why or 'FALSE'} · v4: {why4 or 'FALSE'}"


def listeners_close():
    for name, (srv, pnum, vers, port) in list(LISTENERS.items()):
        pmap(2, pnum, vers, port)
        try:
            srv.close()
        except OSError:
            pass
        LISTENERS.pop(name, None)


NULL_PROC = {"nfs4-cb": "CB_NULL"}
NO_RPCBIND = ("nfs4-cb",)


def do_listen(T, h, where):
    name = h.get("conn") or "cb"
    prog_name = h.get("prog") or "nlm4"
    try:
        pnum, vers = T.proc(prog_name, NULL_PROC.get(prog_name, "NULL"))[:2]
    except xdr.XdrError as e:
        raise Fail("static_check_failed", f"{where}: prog {prog_name!r} is unknown ({e})")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    pmap(2, pnum, vers, port)
    ok, why = pmap(1, pnum, vers, port)
    LISTENERS[name] = (srv, pnum, vers, port)
    if not ok and prog_name not in NO_RPCBIND:
        raise Fail("setup_failed",
                   f"{where}: could not register {pnum} v{vers} tcp {port} with "
                   f"rpcbind - {why}. The server asks rpcbind to find the callback port, so "
                   f"without registering it cannot be received")
    return {"action": "listen", "prog": prog_name, "program": pnum,
            "vers": vers, "port": port, "rpcbind": bool(ok),
            "uaddr": ua_of(LAB["in_export"], port),
            **({"_why": "an NFSv4 callback is not found through rpcbind - in 4.0 it is "
                        "the cb_location of SETCLIENTID and in 4.1 the same connection (the back channel). "
                        "It registers anyway but does not break the step on a failure"}
               if prog_name in NO_RPCBIND else {})}


CB_BUDGET_S = float(os.environ.get("CB_BUDGET_S", 60))
CB_RETRY_S = float(os.environ.get("CB_RETRY_S", 2))
CB = {"spent": 0.0, "timedout": False}


def cb_case(T, uname, num):
    for c in (T.unions[uname].get("cases") or []):
        if num in (c.get("values_int") or []):
            return c
    return None


def cb_opname(T, num):
    vals = (T.enums.get("nfs_cb_opnum4") or {}).get("values") or {}
    for k, v in vals.items():
        if v == num:
            return k
    return None


def cb_reply_body(T, prog_name, args, h, where):
    cr = h.get("cb_reply") or {}
    if cr.get("raw"):
        return bytes.fromhex(cr["raw"]), {"raw": cr["raw"]}
    if prog_name != "nfs4-cb":
        return None, {"cookie": (args or {}).get("cookie", b""),
                      "stat": {"stat": h.get("reply") or "NLM4_GRANTED"}}
    st = cr.get("status") or "NFS4_OK"
    ost = cr.get("op_status") or "NFS4_OK"
    resarray, names = [], []
    for entry in ((args or {}).get("argarray") or []):
        if not isinstance(entry, dict):
            continue
        num = entry.get("argop")
        if not isinstance(num, int):
            continue
        ac = cb_case(T, "nfs_cb_argop4", num)
        rc = cb_case(T, "nfs_cb_resop4", num)
        if rc is None or (rc.get("arm") or {}).get("kind") == "void":
            continue
        nm = cb_opname(T, num)
        names.append(nm or num)
        aarm = (ac or {}).get("arm") or {}
        a_in = entry.get(aarm.get("name")) if aarm.get("name") else None
        if not isinstance(a_in, dict):
            a_in = {}
        rarm = rc["arm"]
        if nm == "OP_CB_SEQUENCE":
            ok = {"csr_sessionid": a_in.get("csa_sessionid", b"\x00" * 16),
                  "csr_sequenceid": a_in.get("csa_sequenceid", 1),
                  "csr_slotid": a_in.get("csa_slotid", 0),
                  "csr_highest_slotid": a_in.get("csa_highest_slotid", 0),
                  "csr_target_highest_slotid": a_in.get("csa_highest_slotid", 0)}
            ok.update(dict(cr.get("seq") or {}))
            resarray.append({"resop": num,
                             rarm["name"]: {"csr_status": ost,
                                            "csr_resok4": ok}})
        else:
            resarray.append({"resop": num, rarm["name"]: {"status": ost}})
    res = {"status": st, "tag": (args or {}).get("tag", b""),
           "resarray": resarray}
    return None, res


def _conn_record(c, timeout):
    sock = getattr(c, "s", None)
    if sock is None:
        return None
    try:
        return _record(sock, timeout=timeout)
    except (socket.timeout, OSError):
        return None


def do_await(T, h, where, conns=None):
    name = h.get("conn") or "cb"
    ent = LISTENERS.get(name)
    _bc = None
    if ent is None and conns is not None:
        _ks = [k for k in getattr(conns, "_c", {}) if k[0] == name]
        _ks.sort(key=lambda k: (k[1] != 2049, k[1]))
        if _ks:
            _bc = conns._c[_ks[0]]
    if ent is None and _bc is not None:
        c = _bc
        tmo = min(float(h.get("timeout_s") or 25),
                  max(0.0, CB_BUDGET_S - CB["spent"]))
        t0 = time.monotonic()
        raw = _conn_record(c, tmo)
        CB["spent"] += time.monotonic() - t0
        if not raw or len(raw) < 24:
            CB["timedout"] = True
            return {"action": "await_callback", "got": None, "backchannel": name,
                    "why": f"no callback came on the back channel within {tmo:.0f} s "
                           f"(cumulative {CB['spent']:.0f}/{CB_BUDGET_S:.0f} s)"}
        xid, mtype = struct.unpack(">II", raw[:8])
        if mtype != 0:
            return {"action": "await_callback", "got": None, "backchannel": name,
                    "why": "what came on that connection is **not a call** (it is a response) - "
                           "it got mixed with the requests. Put a back-channel step between requests"}
        _rv, cprog, cvers, cproc = struct.unpack(">IIII", raw[8:24])
        off = _skip_auth(raw, 24)
        prog_name = h.get("prog") or "nfs4-cb"
        args, pname, rest = _cb_decode(T, prog_name, cproc, raw, off)
        body, res = cb_reply_body(T, prog_name, args, h, where)
        if body is None and rest:
            try:
                body = T.encode(rest, res)
            except (xdr.XdrError, KeyError, TypeError, ValueError) as e:
                body, res = b"", {"_encode_error": str(e)}
        rep = (struct.pack(">IIII", xid, 1, 0, 0) + struct.pack(">I", 0)
               + struct.pack(">I", 0) + (body or b""))
        try:
            c.s.sendall(rpclib.mark(rep))
        except OSError as e:
            return {"action": "await_callback", "backchannel": name,
                    "got": {"proc": cproc, "name": pname},
                    "why": f"could not send an answer: {e}"}
        return {"action": "await_callback", "backchannel": name,
                "got": {"prog": cprog, "vers": cvers, "proc": cproc,
                        "name": pname, "xid": xid,
                        "args": json.loads(json.dumps(args, default=_hexy))},
                "replied": res if isinstance(res, dict) else {}}
    if ent is None:
        raise Fail("setup_failed",
                   f"{where}: it is not listening - put an action=listen step first")
    srv, pnum, vers, _port = ent
    tmo = float(h.get("timeout_s") or 25)
    if CB["timedout"]:
        tmo = min(tmo, CB_RETRY_S)
    left = CB_BUDGET_S - CB["spent"]
    if left <= 0:
        return {"action": "await_callback", "got": None,
                "why": f"the total callback wait went over the limit of {CB_BUDGET_S} s - "
                       f"not waiting any longer (the budget of one measurement)"}
    tmo = min(tmo, left)
    srv.settimeout(tmo)
    t0 = time.monotonic()
    try:
        c, peer = srv.accept()
    except (socket.timeout, OSError) as e:
        CB["spent"] += time.monotonic() - t0
        CB["timedout"] = True
        return {"action": "await_callback", "got": None,
                "why": f"no callback came within {tmo} s ({type(e).__name__}) - "
                       f"cumulative wait {CB['spent']:.0f}/{CB_BUDGET_S:.0f} s"}
    CB["spent"] += time.monotonic() - t0
    try:
        raw = _record(c, timeout=10.0)
        if not raw or len(raw) < 24:
            return {"action": "await_callback", "got": None,
                    "why": "the callback connection came but no RPC record did",
                    "peer": peer[0]}
        xid, mtype, _rv, cprog, cvers, cproc = struct.unpack(">IIIIII", raw[:24])
        off = _skip_auth(raw, 24)
        prog_name = h.get("prog") or "nlm4"
        args, pname, rest = _cb_decode(T, prog_name, cproc, raw, off)
        body, res = cb_reply_body(T, prog_name, args, h, where)
        if body is None:
            body = b""
            if rest:
                try:
                    body = T.encode(rest, res)
                except (xdr.XdrError, KeyError, TypeError, ValueError) as e:
                    body = b""
                    res = {"_encode_error": str(e)}
        rep = (struct.pack(">IIII", xid, 1, 0, 0) + struct.pack(">I", 0)
               + struct.pack(">I", 0) + body)
        c.sendall(rpclib.mark(rep))
        return {"action": "await_callback", "peer": peer[0],
                "got": {"prog": cprog, "vers": cvers, "proc": cproc,
                        "name": pname, "xid": xid,
                        "args": json.loads(json.dumps(args, default=_hexy))},
                "replied": {"void": not rest,
                            **(res if isinstance(res, dict) else {})}}
    finally:
        try:
            c.close()
        except OSError:
            pass


def _cb_decode(T, prog_name, cproc, raw, off):
    pname, argt, rest = None, None, None
    for cand in T.procs(prog_name):
        _pn, _vs, no, at, rs = T.proc(prog_name, cand)
        if no == cproc:
            pname, argt, rest = cand, at, rs
            break
    args = None
    if argt:
        try:
            args, _used = T.decode(argt, raw, off)
        except (xdr.XdrError, struct.error) as e:
            args = {"_decode_error": str(e)}
    return args, pname, rest


def _hexy(v):
    return v.hex() if isinstance(v, (bytes, bytearray)) else str(v)


def _safe(v, depth=0):
    if depth > 8:
        return "…"
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, dict):
        return {str(k): _safe(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_safe(x, depth + 1) for x in v[:64]]
    if isinstance(v, (int, float, bool)) or v is None or isinstance(v, str):
        return v
    return str(v)




PRIV_PORTS = 1024 - 600


def do_action(T, lab, conns, h, ident, where):
    act = h.get("action")
    name = h.get("conn")
    if act not in CONN_ACTIONS:
        raise Fail("static_check_failed",
                   f"{where}: unknown connection action {act!r} (the ones it knows are {CONN_ACTIONS})")
    if not name and act != "wait":
        raise Fail("static_check_failed", f"{where}: the connection action has no conn")
    if act == "wait":
        return do_wait(h, where)
    if act == "listen":
        return do_listen(T, h, where)
    if act == "await_callback":
        return do_await(T, h, where, conns)
    done = []
    if act in ("close", "reset", "reconnect"):
        olds = [k for k in list(conns._c) if k[0] == name]
        if not olds and act != "reconnect":
            raise Fail("setup_failed",
                       f"{where}: cannot {act} the connection {name!r}, which is not open "
                       f"(send on that connection first, or put an open step)")
        for k in olds:
            c = conns._c.pop(k)
            try:
                if act == "reset":
                    c.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                   struct.pack("ii", 1, 0))
                c.close()
            except OSError as e:
                done.append({"conn": k[0], "port": k[1], "how": act,
                             "error": str(e)})
                continue
            done.append({"conn": k[0], "port": k[1], "how": act})
    if act in ("open", "reconnect"):
        prog = h.get("prog") or "nfs3"
        try:
            pnum, vers = T.proc(prog, "NULL")[:2]
        except xdr.XdrError as e:
            raise Fail("static_check_failed",
                       f"{where}: the prog {prog!r} of the connection action is unknown ({e})")
        port = lab.port(pnum, vers)
        n = max(1, int(h.get("repeat") or 1))
        if ident.get("port", "privileged") == "privileged":
            have = sum(1 for k in conns._c if k[1] == port)
            if have + n > PRIV_PORTS:
                raise Fail("static_check_failed",
                           f"{where}: it asks for {have + n} concurrent privileged connections to "
                           f"port {port} - a privileged port is 600-1023, only {PRIV_PORTS} of them, so "
                           f"there are not that many 4-tuples. Lower repeat to "
                           f"{PRIV_PORTS - have} or fewer, or write the identity's "
                           f"port as unprivileged")
        for i in range(n):
            nm = name if i == 0 else f"{name}#{i + 1}"
            conns.get(nm, port, ident["src"],
                      ident.get("port", "privileged") == "privileged")
            done.append({"conn": nm, "port": port, "how": "open"})
    return {"action": act, "conns": done}


AUTH_KINDS = ("", "sys", "null", "tls", "gss_init")

GSS_PROBE_TOKEN = bytes.fromhex("60 06 06 04 2b 06 01 05".replace(" ", ""))


def auth_cred(T, auth, ident, body, h):
    length = (h.get("wire") or {}).get("credential_length")
    if auth in ("", "sys"):
        return rpclib.cred(
            rpclib.AUTH_SYS,
            rpclib.auth_sys(uid=LAB["uid"], gid=LAB["gid"],
                            machine=ident["caller_name"].encode()),
            length=length), body
    if auth == "null":
        return rpclib.cred(rpclib.AUTH_NULL, length=length), body
    if auth == "tls":
        return rpclib.cred(rpclib.AUTH_TLS, length=length), body
    if auth == "gss_init":
        tok = h.get("gss_token")
        tok = bytes.fromhex(tok) if tok else GSS_PROBE_TOKEN
        cr = rpclib.cred(
            rpclib.RPCSEC_GSS, struct.pack(">IIIII", 1, 1, 0, 1, 0),
            length=length)
        return cr, rpclib.opaque(tok)
    raise Fail("static_check_failed",
               f"unknown credential kind {auth!r} (the ones it knows are {AUTH_KINDS})")


def cb_answer(c, b):
    xid = b[:4]
    try:
        _prog, _vers, pno = struct.unpack(">III", b[16:28])
    except struct.error:
        return False
    body = b"" if pno == 0 else struct.pack(">III", 10004, 0, 0)
    rep = xid + struct.pack(">IIIII", 1, 0, 0, 0, 0) + body
    try:
        c.send(rpclib.mark(rep))
    except OSError:
        return False
    CB["answered"] = CB.get("answered", 0) + 1
    return True


def recv_reply(c, xid):
    for _ in range(8):
        raw = c.recv()
        if not raw:
            return raw
        b = raw[4:]
        if len(b) >= 28 and struct.unpack(">I", b[4:8])[0] == 0:
            if cb_answer(c, b):
                continue
            return b""
        if b[:4] != xid:
            CB["stale"] = CB.get("stale", 0) + 1
            continue
        return raw
    return b""


def call(T, lab, conns, conn_name, prog, proc, args, ident, auth="sys", h=None,
         meta=None):
    pnum, vers, pno, argt, rest = T.proc(prog, proc)
    port = lab.port(pnum, vers)
    body = T.encode(argt, args) if argt else b""
    cr, body = auth_cred(T, auth, ident, body, h or {})
    wire = (h or {}).get("wire") or {}
    verifier = rpclib.cred(length=wire.get("verifier_length"))
    raw_compound = any("opnum" in row for row in ((h or {}).get("ops") or []))
    c = conns.get(conn_name, port, ident["src"],
                  ident.get("port", "privileged") == "privileged")
    msg = rpclib.call(pnum, vers, pno, credential=cr,
                      verifier=verifier, args=body)
    c.send(rpclib.mark(msg, last=wire.get("record_last", True),
                       length=wire.get("record_length")))
    raw = recv_reply(c, msg[:4])
    if meta is not None:
        meta["recv_bytes"] = max(0, len(raw) - 4) if raw else 0
    if not raw:
        if auth in ("gss_init", "tls"):
            return None, 0, body, "dropped"
        raise Fail("server_unresponsive",
                   f"{prog} {proc}: **there is no response** to a correct call - the server "
                   f"stopped partway through the order. This is not for the harness to fix")
    b = raw[4:]
    if len(b) < 12:
        raise Fail("server_unresponsive",
                   f"{prog} {proc}: the response is {len(b)} bytes (not even the 12 bytes of an RPC "
                   f"header) - the server cut it off partway")
    _xid, mtype, rstat = struct.unpack(">III", b[:12])
    if mtype != 1:
        raise Fail("server_unresponsive",
                   f"{prog} {proc}: it is not a response (mtype={mtype}) - the server sent "
                   f"bytes that are not RPC")
    if rstat == 1:
        why = "denied"
        if len(b) >= 16:
            w = struct.unpack(">I", b[12:16])[0]
            if w == 1 and len(b) >= 20:
                why = f"denied:auth={struct.unpack('>I', b[16:20])[0]}"
            elif w == 0:
                why = "denied:rpc_mismatch"
            else:
                why = f"denied:{w}"
        return None, 0, body, why
    if len(b) < 20:
        raise Fail("transport_error", f"{prog} {proc}: the response is short ({len(b)}B)")
    vlen = struct.unpack(">I", b[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if len(b) < off + 4:
        raise Fail("transport_error",
                   f"{prog} {proc}: it is cut off after the verifier ({len(b)}B, off={off})")
    acc = struct.unpack(">I", b[off:off + 4])[0]
    if acc != 0:
        names = {1: "PROG_UNAVAIL", 2: "PROG_MISMATCH", 3: "PROC_UNAVAIL",
                 4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"}
        return None, 0, body, f"accepted:{names.get(acc, acc)}"
    if not rest:
        return None, 0, body, None
    try:
        res, used = T.decode(rest, b, off + 4)
    except xdr.XdrError as e:
        if raw_compound:
            payload = b[off + 4:]
            return ({"_wire_decode_error": str(e),
                     "_wire_response_hex": payload.hex()},
                    0, body, None)
        raise Fail("decode_failed",
                   f"{prog} {proc}: could not parse the response - {e}. Got "
                   f"{len(b)} bytes: {b[off + 4:off + 4 + 256].hex()}")
    return res, len(b) - used, body, None


def status_of(T, prog, proc, res):
    try:
        dom = T.result_status(prog, proc)
    except xdr.XdrError:
        dom = None
    if res is None or not dom:
        return None
    named, loose = None, None
    for l in T.leaves(T.proc(prog, proc)[4]):
        cur = res
        for seg in (l["path"].split(".") if l["path"] else []):
            if not isinstance(cur, dict) or seg not in cur:
                cur = None
                break
            cur = cur[seg]
        from_union = False
        if isinstance(cur, dict) and l.get("kind") == "union":
            dn = (l.get("discriminant") or {}).get("name")
            if dn:
                cur = cur.get(dn)
                from_union = True
        if not isinstance(cur, str) or cur not in dom:
            continue
        if l.get("domain") or from_union:
            if named is None:
                named = cur
        elif loose is None:
            loose = cur
    return named if named is not None else loose


def fh_identity(idents):
    for i in idents.values():
        if i.get("src") == "in_export":
            return i
    raise Fail("setup_failed",
               "there is no identity with src=in_export - MOUNT is refused from outside the export, so "
               "a file handle cannot be obtained")


def acquire_fh(T, lab, conns, how, ident):
    if how == "mount_root":
        res, _, _, rpcw = call(T, lab, conns, "_mnt3", "mount3", "MNT",
                               lab.export.encode(), ident)
        if rpcw:
            raise Fail("setup_failed", f"MOUNT v3 MNT: RPC {rpcw}")
        if res.get("fhs_status") != "MNT3_OK":
            raise Fail("setup_failed", f"MOUNT v3 MNT: {res.get('fhs_status')}")
        return res["mountinfo"]["fhandle"]
    if how == "nfs3_lookup":
        root = acquire_fh(T, lab, conns, "mount_root", ident)
        res, _, _, rpcw = call(T, lab, conns, "_nfs3", "nfs3", "LOOKUP",
                               {"what": {"dir": {"data": root},
                                         "name": lab.file.encode()}}, ident)
        if rpcw:
            raise Fail("setup_failed", f"NFSv3 LOOKUP: RPC {rpcw}")
        if res.get("status") != "NFS3_OK":
            raise Fail("setup_failed", f"NFSv3 LOOKUP {lab.file}: {res.get('status')}")
        return res["resok"]["object"]["data"]
    if how == "nfs2_form":
        r1, _, _, rpcw = call(T, lab, conns, "_mnt1", "mount1", "MNT",
                              lab.export.encode(), ident)
        if rpcw:
            raise Fail("setup_failed", f"MOUNT v1 MNT: RPC {rpcw}")
        v1 = r1.get("directory")
        if v1 is None or len(v1) != 32:
            raise Fail("setup_failed",
                       f"MOUNT v1 MNT did not give a 32-byte handle "
                       f"(status={r1.get('status')})")
        if v1[2] != 0x04:
            raise Fail("setup_failed",
                       f"the fh_fsid_type of the MOUNT v1 handle is not 4 ({v1[2]}) - "
                       f"the premise that [4:12] is an 8-byte fsid breaks")
        v3 = acquire_fh(T, lab, conns, "nfs3_lookup", ident)
        if len(v3) != 36:
            raise Fail("setup_failed",
                       f"the NFSv3 handle is not 36 bytes ({len(v3)}) - "
                       f"the premise that [28:] is an 8-byte fileid breaks")
        hdr = bytes([v1[0], v1[1], v1[2], v3[3]])
        synth = hdr + v1[4:12] + v3[28:]
        if len(synth) > 32:
            raise Fail("setup_failed", f"the synthesised handle is over 32 bytes ({len(synth)})")
        return synth + b"\0" * (32 - len(synth))
    raise Fail("setup_failed", f"unknown way of obtaining a handle {how!r}")


def role_fill(role, ident, fh, fh_dir):
    if role == "nonce":
        return os.urandom(8)
    if role == "handle_dir":
        return fh_dir
    if role == "handle":
        return fh
    if role == "identity_host":
        return ident["caller_name"].encode()
    return None


def ua_of(host, port):
    return f"{host}.{(port >> 8) & 0xFF}.{port & 0xFF}"


def listener_val(v, where):
    kind, _, name = v.partition(":")
    name = name or "cb"
    ent = LISTENERS.get(name)
    if ent is None:
        raise Fail("setup_failed",
                   f"{where}: it is {v!r} but nothing is listening under that name - put an "
                   f"action=listen step first (conn: {name!r})")
    _srv, pnum, vers, port = ent
    if kind == "listener":
        return ua_of(LAB["in_export"], port).encode()
    if kind == "listener_netid":
        return b"tcp"
    if kind == "listener_prog":
        return pnum
    if kind == "listener_vers":
        return vers
    if kind == "listener_port":
        return port
    raise Fail("static_check_failed", f"{where}: unknown substitution {v!r}")


def coerce_val(v, kind, slots, where, spec=None, op=None):
    if isinstance(v, dict) and "declared_length" in v:
        if set(v) != {"data", "declared_length"}:
            raise Fail("static_check_failed",
                       f"{where}: a length override needs only data and declared_length")
        raw_length = v["declared_length"]
        if isinstance(raw_length, bool) or not isinstance(raw_length, (int, str)):
            raise Fail("static_check_failed",
                       f"{where}: declared_length is not a 32-bit integer")
        try:
            length = int(raw_length, 0) if isinstance(raw_length, str) else raw_length
        except ValueError:
            raise Fail("static_check_failed",
                       f"{where}: declared_length is not a 32-bit integer")
        if not 0 <= length <= 0xffffffff:
            raise Fail("static_check_failed",
                       f"{where}: declared_length does not fit in 32 bits")
        return {"data": coerce_val(v["data"], kind, slots, where, spec, op),
                "declared_length": length}
    if kind == "vararray" and (spec or {}).get("type") == "stateid4":
        out = []
        for item in (v or []):
            if isinstance(item, dict):
                if set(("seqid", "other")) - set(item):
                    raise Fail("static_check_failed", f"{where}: an explicit stateid needs seqid and other")
                row = dict(item)
                if isinstance(row.get("other"), str):
                    row["other"] = bytes.fromhex(row["other"])
                out.append(row)
                continue
            text = str(item).strip().lower()
            prefix = "deleg_stateid" if "deleg" in text else "open_stateid"
            seq = STATE.get(prefix + "_seqid")
            other = STATE.get(prefix + "_other")
            if seq is None or other is None:
                raise Fail("setup_failed", f"{where}: {prefix} is not there yet")
            if text.startswith("predict:"):
                seq += int(text.split(":", 1)[1], 0)
            elif text not in ("stateid", "open_stateid", "delegation", "deleg_stateid"):
                raise Fail("static_check_failed", f"{where}: unknown stateid selector {item!r}")
            out.append({"seqid": seq & 0xffffffff, "other": other})
        return out
    if isinstance(v, str) and v.split(":", 1)[0] in (
            "listener", "listener_netid", "listener_prog", "listener_vers",
            "listener_port"):
        return listener_val(v, where)
    if isinstance(v, str) and v.startswith("$"):
        name = v[1:]
        if name not in slots:
            raise Fail("setup_failed", f"slots that are not bound {v}")
        return bytes.fromhex(slots[name])
    if isinstance(v, str) and kind in ("varopaque", "fixopaque"):
        try:
            return bytes.fromhex(v)
        except ValueError:
            raise Fail("static_check_failed",
                       f"{where}: the value of a byte field is not hex ({v!r}). "
                       f"A varopaque or fixopaque is written in hex "
                       f"(for example 4 bytes = \"41414141\")")
    if isinstance(v, str) and kind == "string":
        return v.encode()
    return v


def fill(T, R, prog, proc, seed_args, ident, fh, slots, fh_dir=None):
    paths = T.arg_paths(prog, proc, seed_args)
    out = {}
    for p, spec in paths.items():
        try:
            role = SD.role_of(R, prog, proc, p, T)
        except SD.Bad as e:
            raise Fail("setup_failed", str(e))
        got = role_fill(role, ident, fh, fh_dir)
        if got is not None:
            out[p] = got
        else:
            if p not in seed_args:
                raise Fail("setup_failed", f"{prog} {proc}: the seed has no {p}")
            out[p] = coerce_val(seed_args[p], spec["kind"], slots,
                                f"{prog} {proc} {p}", spec=spec)
    built = T.build_args(prog, proc, out)[1]
    if set(paths) == {""} and isinstance(built, dict) and "" in built:
        return built[""]
    return built


def nfs4_minor(prog):
    if prog.startswith("nfs4."):
        tail = prog.split(".", 1)[1]
        if tail.isdigit():
            return int(tail)
    return 0


def argop_arms(T):
    _kind, u = T.resolve("nfs_argop4")
    arms = {}
    for c in u.get("cases") or []:
        arm = c.get("arm")
        if not arm:
            continue
        for v in c.get("values") or []:
            arms[v] = (arm.get("name"), arm.get("type"))
    return arms


def op_role_of(R, op, path):
    m = (R.get("ops") or {}).get(op)
    if m is None:
        raise Fail("setup_failed",
                   f"the roles of {op} are not laid out - they have to go into the "
                   f"`ops` of xdr/field_roles.json")
    if path not in m:
        raise Fail("setup_failed", f"the {path!r} of {op} has no role")
    return m[path]


def nest_flat(flat, where):
    out = {}
    for p, v in flat.items():
        cur = out
        segs = p.split(".")
        for s in segs[:-1]:
            nxt = cur.setdefault(s, {})
            if not isinstance(nxt, dict):
                raise Fail("setup_failed", f"{where}: the field paths overlap ({p})")
            cur = nxt
        cur[segs[-1]] = v
    return out


SLOT_LOCK = threading.Lock()
SLOTS = {}
SEQ_NOT_CONSUMED = ("NFS4ERR_SEQ_MISORDERED", "NFS4ERR_BADSLOT",
                    "NFS4ERR_BADSESSION", "NFS4ERR_DEADSESSION",
                    "NFS4ERR_SEQ_FALSE_RETRY", "NFS4ERR_RETRY_UNCACHED_REP")


def _tbl(sessionid):
    key = (sessionid.hex() if isinstance(sessionid, (bytes, bytearray))
           else str(sessionid))
    return SLOTS.setdefault(key, {"max": 1, "next": {}, "busy": set()})


def slots_reset(sessionid, mx):
    with SLOT_LOCK:
        if sessionid is None:
            SLOTS.clear()
            return
        _tbl(sessionid).update({"max": max(1, int(mx or 1)),
                                "next": {}, "busy": set()})


def slot_take(where, sessionid):
    for _ in range(200):
        with SLOT_LOCK:
            t = _tbl(sessionid)
            mx = max(1, int(t["max"]))
            for sl in range(mx):
                if sl not in t["busy"]:
                    t["busy"].add(sl)
                    return sl, int(t["next"].get(sl, 1)), mx - 1
        time.sleep(0.05)
    raise Fail("setup_failed",
               f"{where}: all {_tbl(sessionid)['max']} session slots are in use - "
               f"the ca_maxrequests of CREATE_SESSION has to be set to at least the number "
               f"sent at the same time")


def slot_done(sessionid, sl, consumed):
    with SLOT_LOCK:
        t = _tbl(sessionid)
        if consumed:
            t["next"][sl] = int(t["next"].get(sl, 1)) + 1
        t["busy"].discard(sl)


def seq_consumed(op_status):
    for x in op_status or []:
        if x.get("op") == "OP_SEQUENCE":
            return x.get("status") not in SEQ_NOT_CONSUMED
    return True


STATE_BY_TAIL = {
    "clientid": "clientid",
    "csa_clientid": "clientid",
    "dca_clientid": "clientid",
    "eir_clientid": "clientid",
    "setclientid_confirm": "confirm",
    "csa_sequence": "sequenceid",
    "sa_sessionid": "sessionid",
    "dsa_sessionid": "sessionid",
    "bctsa_sessid": "sessionid",
    "open_seqid": "open_seqid",
    "lock_seqid": "lock_seqid",
    "seqid": "open_seqid",
}

HARVEST_BY_NAME = {
    "eir_clientid": "clientid",
    "clientid": "clientid",
    "setclientid_confirm": "confirm",
    "eir_sequenceid": "sequenceid",
    "csr_sessionid": "sessionid",
}

STATE = {}

CONN_STATE = {}
CONN_KEYS = ("clientid", "confirm", "sequenceid", "sessionid")


def conn_state(conn):
    return CONN_STATE.setdefault(conn or "", {})


def sess_of(conn):
    return conn_state(conn).get("sessionid") or STATE.get("sessionid")


def ok_anyway(op, want, saw):
    return (op == "OP_RECLAIM_COMPLETE" and want == "NFS4_OK"
            and saw == "NFS4ERR_COMPLETE_ALREADY" and STATE.get("reclaimed"))


def state_reset():
    PREDICTED.clear()
    STATE.clear()
    CONN_STATE.clear()
    CB.update({"spent": 0.0, "timedout": False})
    STATE.update({"open_seqid": 0, "lock_seqid": 0})
    slots_reset(None, 1)


def _dig(v, name, depth=0):
    if depth > 8:
        return None
    if isinstance(v, dict):
        if name in v:
            return v[name]
        for x in v.values():
            r = _dig(x, name, depth + 1)
            if r is not None:
                return r
    elif isinstance(v, (list, tuple)):
        for x in v:
            r = _dig(x, name, depth + 1)
            if r is not None:
                return r
    return None


def harvest(res, ops, conn=None):
    cs = conn_state(conn)
    for name, key in HARVEST_BY_NAME.items():
        v = _dig(res, name)
        if v is not None:
            STATE[key] = v
            if key in CONN_KEYS:
                cs[key] = v
    for name, kind in (("stateid", "open_stateid"),
                       ("open_stateid", "open_stateid"),
                       ("lock_stateid", "lock_stateid")):
        v = _dig(res, name)
        if isinstance(v, dict) and "other" in v:
            for tail in ("seqid", "other"):
                STATE[f"{kind}_{tail}"] = v.get(tail)
                STATE[f"stateid_{tail}"] = v.get(tail)
    dl = _dig(res, "delegation")
    if isinstance(dl, dict):
        dv = _dig(dl, "stateid")
        if isinstance(dv, dict) and "other" in dv:
            for tail in ("seqid", "other"):
                STATE[f"deleg_stateid_{tail}"] = dv.get(tail)
    sid = _dig(res, "csr_sessionid")
    if sid is not None:
        fore = _dig(res, "csr_fore_chan_attrs")
        mx = fore.get("ca_maxrequests") if isinstance(fore, dict) else None
        slots_reset(sid, mx or 1)
    for o in ops or []:
        if o.get("op") == "OP_RECLAIM_COMPLETE":
            STATE["reclaimed"] = True
        if o.get("op") in ("OP_OPEN", "OP_OPEN_CONFIRM", "OP_CLOSE"):
            STATE["open_seqid"] = int(STATE.get("open_seqid") or 0) + 1
        if o.get("op") == "OP_LOCK":
            STATE["lock_seqid"] = int(STATE.get("lock_seqid") or 0) + 1


WHY_NO_STATEID = {
    "lock_stateid": "a lock stateid is **given by an OP_LOCK** - there is no LOCK step in front",
    "deleg_stateid": "a delegation stateid only comes about **when an OPEN gives a delegation** - either "
                     "the OPEN in front was not given one (delegation NONE) or that OPEN is "
                     "**in the same overlap group as this step**, so there is no response yet. "
                     "nfsd does not delegate to a client it cannot call back: "
                     "**in NFSv4.1** turning CONN_BACK_CHAN on in the csa_flags of "
                     "CREATE_SESSION is enough (the back channel is the same connection - "
                     "listen is not used. The runner answers the CB_* itself), and "
                     "**NFSv4.0** needs a cb_location plus listen",
    "open_stateid": "an open stateid is **given by an OP_OPEN** - there is no OPEN step in front",
}


PREDICTED = []


def bind_fill(op, path, spec, where, conn=None, want=None):
    _pred = (str(want).strip() if isinstance(want, str)
             and str(want).strip().startswith("predict:") else None)
    segs = path.split(".")
    tail = segs[-1]
    want = None
    if tail in ("seqid", "other") and len(segs) >= 2 and "stateid" in segs[-2]:
        fld = segs[-2]
        if "lock_stateid" in fld or op == "OP_LOCKU":
            want = "lock_stateid"
        elif "deleg" in fld or op == "OP_DELEGRETURN":
            want = "deleg_stateid"
        else:
            want = "open_stateid"
        key = f"{want}_{tail}"
    else:
        key = STATE_BY_TAIL.get(tail)
    if key is None:
        raise Fail("setup_failed",
                   f"{where}: the {path!r} of {op} is a value the server gives but there is no state key "
                   f"to bind it to - it has to go into STATE_BY_TAIL in run_harness.py")
    cs = conn_state(conn)
    store = cs if key in cs else STATE
    if _pred is not None:
        got = store.get(key)
        arg = _pred[len("predict:"):]
        if arg[:1] in "+-":
            base = got
            if isinstance(base, (bytes, bytearray)):
                base = int.from_bytes(base, "big")
            if isinstance(base, str):
                try:
                    base = int(base, 16)
                except ValueError:
                    base = None
            if base is None:
                base = 0
            v = int(base) + int(arg)
            if isinstance(got, (bytes, bytearray)):
                v = v.to_bytes(len(got), "big", signed=False)
        else:
            v = bytes.fromhex(arg)
            if not isinstance(got, (bytes, bytearray, type(None))) \
                    and spec.get("kind") not in ("fixopaque", "varopaque"):
                v = int.from_bytes(v, "big")
        def _h(x):
            return x.hex() if isinstance(x, (bytes, bytearray)) else x
        PREDICTED.append(
            {"where": where, "op": op, "path": path, "key": key,
             "predicted": _h(v), "harvested": _h(got),
             "matched": (None if got is None else _h(v) == _h(got)),
             "_why": "this is where a value the server gives was sent as a **guess**. "
                     "matched=false means the prediction was wrong, and this row is that fact - "
                     "the measurement goes on anyway"})
        return v
    if key not in store:
        raise Fail("setup_failed",
                   f"{where}: the {key} to put into the {path!r} of {op} is not there yet - "
                   + (WHY_NO_STATEID[want] if want else
                      "an earlier step has to receive that value (clientid and confirm come from "
                      "SETCLIENTID/EXCHANGE_ID, sessionid from CREATE_SESSION, and "
                      "stateid from OPEN/LOCK)"))
    v = store[key]
    if spec.get("kind") == "fixopaque" and isinstance(v, str):
        v = bytes.fromhex(v)
    return v


def special_stateid_value(source, path):
    tail = str(path).rsplit(".", 1)[-1]
    if source not in ("current", "anonymous") or tail not in ("seqid", "other"):
        return None
    if tail == "other":
        return b"\0" * 12
    return 1 if source == "current" else 0


def fill_compound(T, R, prog, proc, seed_args, ident, fh, slots, ops,
                  fh_dir=None, slot=None, conn=None):
    arms = argop_arms(T)
    minor = nfs4_minor(prog)
    seqfill = {} if slot is None else {"sa_slotid": slot[0],
                                       "sa_sequenceid": slot[1],
                                       "sa_highest_slotid": slot[2]}
    argarray = []
    for j, o in enumerate(ops):
        if "opnum" in o:
            try:
                raw_opnum = o["opnum"]
                if isinstance(raw_opnum, bool) or not isinstance(raw_opnum, (int, str)):
                    raise ValueError("opnum is not an integer")
                opnum = int(raw_opnum, 0) if isinstance(raw_opnum, str) else raw_opnum
                body = bytes.fromhex(str(o.get("body_hex") or ""))
                if not 0 <= opnum <= 0xffffffff:
                    raise ValueError("opnum is outside uint32")
            except (TypeError, ValueError) as exc:
                raise Fail("static_check_failed",
                           f"ops[{j}]: invalid raw operation ({exc})")
            argarray.append(xdr.RawXdr(struct.pack(">I", opnum) + body))
            continue
        op = o.get("op")
        if op not in arms:
            raise Fail("setup_failed", f"ops[{j}]: the op {op!r} is not in the table")
        if not T.op_supported(op):
            raise Fail("setup_failed",
                       f"ops[{j}]: {op} is not supported by this kernel "
                       f"(supported=false in nfs4_ops.json)")
        armname, argtype = arms[op]
        entry = {"argop": op}
        if argtype:
            flat = {}

            def sel(dpath, _j=j):
                return seed_args.get(f"ops[{_j}].{dpath}")

            for lf in T.op_leaves(argtype, sel=sel):
                pth = lf.get("path") or ""
                role = op_role_of(R, op, pth)
                got = role_fill(role, ident, fh, fh_dir)
                if got is None and role == "server_state":
                    source = o.get("stateid_source")
                    special = special_stateid_value(source, pth)
                    if special is not None:
                        got = special
                    else:
                        got = (seqfill[pth]
                               if op == "OP_SEQUENCE" and pth in seqfill
                               else bind_fill(
                                   op, pth, lf, f"ops[{j}]", conn,
                                   want=seed_args.get(f"ops[{j}].{pth}")))
                if got is not None:
                    flat[pth] = got
                    continue
                key = f"ops[{j}].{pth}" if pth else f"ops[{j}]"
                if key not in seed_args:
                    raise Fail("setup_failed", f"{op}: the seed has no {key}")
                flat[pth] = coerce_val(seed_args[key], lf.get("kind"), slots,
                                       f"ops[{j}] {op} {pth}", spec=lf, op=op)
            entry[armname] = nest_flat(flat, f"ops[{j}] {op}")
        argarray.append(entry)
    tag = seed_args.get("tag", b"")
    if isinstance(tag, str):
        tag = tag.encode()
    return {"tag": tag, "minorversion": minor, "argarray": argarray}


def compound_op_status(res):
    out = []
    for r in (res or {}).get("resarray") or []:
        op = r.get("resop")
        st = None
        for key, v in r.items():
            if key == "resop" or not isinstance(v, dict):
                continue
            st = _dig_status(v) or st
        out.append({"op": op, "status": st if isinstance(st, str) else None})
    return out


def _dig_status(v, depth=0):
    if depth > 6 or not isinstance(v, dict):
        return None
    for k, x in v.items():
        if isinstance(x, str) and (k in ("status", "stat")
                                   or k.endswith("_status") or k.endswith("_stat")):
            return x
    for x in v.values():
        r = _dig_status(x, depth + 1)
        if r is not None:
            return r
    return None


def send_one(T, R, lab, conns, idents, slots, fh, h, sd_step, blk, k, it, rec,
             fh_dir=None):
    prog, proc = h.get("prog"), h.get("proc")
    ident = idents.get(h["as"])
    if ident is None:
        raise Fail("setup_failed", f"{blk}[{k}]: unknown identity {h['as']!r}")
    if h.get("action"):
        got = do_action(T, lab, conns, h, ident, f"{blk}[{k}]")
        return {"i": k, "iter": it, "prog": h.get("prog"),
                "proc": f"<{h['action']}>", "as": h["as"], "conn": h["conn"],
                "sent_bytes": 0, "status": None, "action": got}
    ops = h.get("ops")
    slot, sid = None, None
    if ops is not None and proc != "COMPOUND":
        raise Fail("static_check_failed",
                   f"{blk}[{k}]: `ops` goes only on a COMPOUND step (proc={proc})")
    if ops is not None and any((o or {}).get("op") == "OP_SEQUENCE" for o in ops):
        sid = sess_of(h.get("conn"))
        slot = slot_take(f"{blk}[{k}]", sid)
    consumed = True
    try:
        if ops is not None:
            args = fill_compound(T, R, prog, proc, sd_step.get("args") or {},
                                 ident, fh, slots, ops, fh_dir=fh_dir, slot=slot,
                                 conn=h.get("conn"))
        else:
            args = fill(T, R, prog, proc, sd_step.get("args") or {}, ident, fh,
                        slots, fh_dir=fh_dir)
        _meta = {}
        res, left, sent, rpcw = call(T, lab, conns, h["conn"], prog, proc, args,
                                     ident, auth=(h.get("auth") or "sys"), h=h,
                                     meta=_meta)
        st = status_of(T, prog, proc, res)
        rec_obs = {"i": k, "iter": it, "prog": prog, "proc": proc, "as": h["as"],
                   "conn": h["conn"], "sent_bytes": len(sent), "sent": sent.hex(),
                   "rpc": rpcw, "status": st, "undecoded": left}
        if slot is not None:
            rec_obs["slot"] = {"slotid": slot[0], "sequenceid": slot[1]}
        if isinstance(res, dict) and res.get("_wire_decode_error"):
            rec_obs["response_decode_error"] = res["_wire_decode_error"]
            rec_obs["response_raw"] = res.get("_wire_response_hex")
        if h.get("auth") and h["auth"] != "sys":
            rec_obs["auth"] = h["auth"]
        if ops is not None:
            harvest(res, ops, h.get("conn"))
            got = compound_op_status(res)
            rec_obs["ops"] = got
            rec_obs["ops_sent"] = [o.get("op", o.get("opnum")) for o in ops]
            if slot is not None:
                consumed = seq_consumed(got)
            want = [(j, o.get("op"), o.get("expect")) for j, o in enumerate(ops)
                    if o.get("expect")]
            if want:
                miss, tol = [], []
                for j, op, w in want:
                    saw = got[j]["status"] if j < len(got) else None
                    if saw == w:
                        continue
                    if ok_anyway(op, w, saw):
                        tol.append({"j": j, "op": op, "expect": w,
                                    "observed": saw,
                                    "why": "RECLAIM_COMPLETE is once per client - "
                                           "if it has been done, COMPLETE_ALREADY "
                                           "is normal"})
                        continue
                    miss.append({"j": j, "op": op, "expect": w, "observed": saw})
                rec_obs["ops_expect_missed"] = miss
                rec_obs["ops_match"] = not miss
                if tol:
                    rec_obs["tolerated"] = tol
        return rec_obs
    finally:
        if slot is not None:
            slot_done(sid, slot[0], consumed)


def _reply_key(value):
    value = str(value or "").upper().replace("RPC_", "")
    return value.split(":", 1)[-1]


def _reply_matches(want, seen):
    if want in (None, ""):
        return True
    if seen is None and _reply_key(want) in ("ACCEPT_SUCCESS", "SUCCESS"):
        return True
    return _reply_key(want) == _reply_key(seen)


def summarise(h, obs, blk, rec, log, overlap=None, block_iter=None):
    want = h.get("expect_reply")
    sts = [o.get("rpc") or o.get("status") for o in obs]
    uniq = sorted({s for s in sts if s is not None}, key=str)
    sts_eff = [(want if (o.get("tolerated") and not o.get("ops_expect_missed")
                         and want not in (None, "")) else st)
               for st, o in zip(sts, obs)]
    if want in (None, ""):
        _ign = {"dropped"} if h.get("auth") in ("tls", "gss_init") else set()
        ok = not any(o.get("rpc") for o in obs if o.get("rpc") not in _ign)
    elif len(obs) > 1 or overlap:
        ok = any(_reply_matches(want, s) for s in sts_eff)
    else:
        ok = bool(sts_eff[:1]) and _reply_matches(want, sts_eff[0])
    ok = ok and all(o.get("ops_match", True) for o in obs)
    anomalies = [s for s in uniq if not _reply_matches(want, s)]
    entry = {"i": obs[0]["i"], "prog": obs[0]["prog"], "proc": obs[0]["proc"],
             "as": obs[0]["as"], "conn": obs[0]["conn"], "expect_reply": want,
             "repeat": len(obs), "n_match": sum(1 for s in sts if _reply_matches(want, s)),
             "statuses": sts, "distinct": uniq,
             "anomalies": anomalies, "match": ok, "obs": obs}
    if overlap:
        entry["overlap"] = overlap
    if block_iter is not None:
        entry["block_iter"] = block_iter
    if any(o.get("ops") for o in obs):
        entry["ops_statuses"] = [o.get("ops") for o in obs]
        miss = [m for o in obs for m in (o.get("ops_expect_missed") or [])]
        if miss:
            entry["ops_expect_missed"] = miss
    rec[blk].append(entry)
    tag = f" x{len(obs)}" if len(obs) > 1 else ""
    ov = f" overlap={overlap}" if overlap else ""
    mark = "" if want in (None, "") else ("  matches" if ok else "  does not match")
    cnt = f" {entry['n_match']}/{len(obs)}" if len(obs) > 1 else ""
    bi = f" block#{block_iter}" if block_iter is not None else ""
    log(f"  {blk}[{obs[0]['i']}] {obs[0]['proc']:18s} as={obs[0]['as']:10s}"
        f"{tag}{ov}{bi} -> {uniq}  expected {want}{mark}{cnt}")
    if anomalies:
        log(f"      statuses that disagreed: {anomalies}")


def one(T, R, lab, conns, idents, slots, fh, h, sd_step, blk, k, rec, log,
        fh_dir=None, block_iter=None):
    n = 1 if h.get("action") else int(h.get("repeat") or 1)
    obs = []
    for it in range(n):
        try:
            obs.append(send_one(T, R, lab, conns, idents, slots, fh, h,
                                sd_step, blk, k, it, rec, fh_dir=fh_dir))
        except Fail as e:
            if blk == "teardown":
                rec[blk].append({"i": k, "proc": h.get("proc"), "error": str(e)})
                log(f"  {blk}[{k}] {h.get('proc')} !! {e}")
                return
            raise
    if obs:
        summarise(h, obs, blk, rec, log, block_iter=block_iter)


def group(T, R, lab, conns, idents, slots, fh, hs, ss, unit, rec, log,
          blkmap=None, idxmap=None, fh_dir=None, block_iter=None):
    blkmap = blkmap or {}
    idxmap = idxmap or {}
    n = int(hs[unit[0]].get("repeat") or 1)
    gid = hs[unit[0]].get("overlap") or hs[unit[0]].get("group") or "contend"
    for k in unit:
        h = hs[k]
        ident = idents.get(h["as"])
        if ident is None:
            raise Fail("setup_failed", f"steps[{k}]: unknown identity {h['as']!r}")
        if h.get("action"):
            continue
        pnum, vers, _p, _a, _r = T.proc(h["prog"], h["proc"])
        conns.get(h["conn"], lab.port(pnum, vers), ident["src"],
                  ident.get("port", "privileged") == "privileged")
    bar = threading.Barrier(len(unit))
    out = {k: [] for k in unit}
    errs = {}
    log(f"  overlap {gid}: sending the steps {unit} x{n} in step")

    def worker(k):
        h, sdx = hs[k], ss[k]
        bk, ik = blkmap.get(k, "steps"), idxmap.get(k, k)
        for it in range(n):
            try:
                bar.wait(timeout=20)
            except threading.BrokenBarrierError:
                return
            try:
                out[k].append(send_one(T, R, lab, conns, idents, slots, fh, h,
                                       sdx, bk, ik, it, rec, fh_dir=fh_dir))
            except Exception as e:
                errs[k] = e
                bar.abort()
                return

    ts = [threading.Thread(target=worker, args=(k,), daemon=True) for k in unit]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=60 + 5 * n)
    if errs:
        k, e = next(iter(errs.items()))
        if peer_closed_error(e):
            raise Fail("peer_closed",
                       f"steps[{k}]: the RPC peer closed the transport ({e}). "
                       "This is a protocol/connection outcome, not a runner crash")
        raise e if isinstance(e, Fail) else Fail("runner_error",
                                                 f"steps[{k}]: {e}")
    for k in unit:
        if out[k]:
            summarise(hs[k], out[k], blkmap.get(k, "steps"), rec, log,
                      overlap=gid, block_iter=block_iter)


def run(harness, sd, T, R, lab, log):
    idents = {i["name"]: i for i in harness.get("identity") or []}
    slots = sd.get("slots") or {}
    conns = Conns(lab)
    rec = {"cand_id": harness["cand_id"], "at": now(),
           "needs": harness.get("needs"), "steps": [], "teardown": [],
           "contend": [],
           "run": "ok", "why": None}
    rec["timing"] = {"gap_ms": (harness.get("timing") or {}).get("gap_ms") or 0}
    PREDICTED.clear()
    try:
        if not idents:
            raise Fail("setup_failed", "there is no identity declaration")
        fh_as = fh_identity(idents)
        fh = acquire_fh(T, lab, conns, harness["needs"]["fh"], fh_as)
        fh_dir = acquire_fh(T, lab, conns, "mount_root", fh_as)
        rec["fh_dir"] = {"method": "mount_root", "len": len(fh_dir),
                         "hex": fh_dir.hex()}
        rec["fh"] = {"method": harness["needs"]["fh"], "as": fh_as["name"],
                     "len": len(fh), "hex": fh.hex()}
        log(f"  fh {harness['needs']['fh']} as={fh_as['name']} "
            f"{len(fh)}B {fh.hex()[:32]}…")
        for blk in ("steps", "teardown"):
            hs = harness.get(blk) or []
            ss = sd.get(blk) or []
            cs = (harness.get("contend") or []) if blk == "steps" else []
            csd = (sd.get("contend") or []) if blk == "steps" else []
            base = len(hs)
            hs_all, ss_all = list(hs) + list(cs), list(ss) + list(csd)
            blkmap = {base + j: "contend" for j in range(len(cs))}
            idxmap = {base + j: j for j in range(len(cs))}
            by_at = {}
            for j, c in enumerate(cs):
                try:
                    at = int(c.get("at"))
                except (TypeError, ValueError):
                    raise Fail("static_check_failed",
                               f"contend[{j}]: `at` is not a step number "
                               f"({c.get('at')!r})")
                if not (0 <= at < base):
                    raise Fail("static_check_failed",
                               f"contend[{j}]: `at`={at} is outside the steps range "
                               f"({base} steps)")
                by_at.setdefault(at, []).append(base + j)

            units, i = [], 0
            while i < len(hs):
                g = hs[i].get("overlap") if blk == "steps" else None
                if not g:
                    units.append([i])
                    i += 1
                    continue
                j = i
                while j < len(hs) and hs[j].get("overlap") == g:
                    j += 1
                units.append(list(range(i, j)))
                i = j
            units = [u + [c for k in u for c in by_at.get(k, [])] for u in units]

            rbs = (harness.get("repeat_blocks") or []) if blk == "steps" else []
            def _times(u):
                k0 = min(u)
                for rb in rbs:
                    if int(rb["from"]) <= k0 <= int(rb["to"]):
                        return int(rb.get("times") or 1), (int(rb["from"]), int(rb["to"]))
                return 1, None

            segs, cur, curkey = [], [], object()
            for unit in units:
                t, key = _times(unit)
                if key is not None and key == curkey:
                    cur.append(unit)
                    continue
                if cur:
                    segs.append((cur, curt, curkey))
                cur, curt, curkey = [unit], t, key
            if cur:
                segs.append((cur, curt, curkey))

            _gap = float((harness.get("timing") or {}).get("gap_ms") or 0) / 1000.0
            _first = [True]

            def _exec(unit, bi):
                if _gap and not _first[0]:
                    time.sleep(_gap)
                _first[0] = False
                tag = ",".join(str(idxmap.get(k, k)) for k in unit)
                trace_mark(f"S3 {harness['cand_id']} STEP_START {blk}:{tag}")
                try:
                    if len(unit) == 1:
                        k = unit[0]
                        one(T, R, lab, conns, idents, slots, fh, hs_all[k], ss_all[k],
                            blkmap.get(k, blk), idxmap.get(k, k), rec, log,
                            fh_dir=fh_dir, block_iter=bi)
                    else:
                        group(T, R, lab, conns, idents, slots, fh, hs_all, ss_all,
                              unit, rec, log, blkmap=blkmap, idxmap=idxmap,
                              fh_dir=fh_dir, block_iter=bi)
                finally:
                    trace_mark(f"S3 {harness['cand_id']} STEP_END {blk}:{tag}")

            for seg_units, times, key in segs:
                if key is None or times <= 1:
                    for unit in seg_units:
                        _exec(unit, None)
                    continue
                log(f"  repeating the block steps[{key[0]}..{key[1]}] x{times} "
                    f"**as one block** (building it again from the setup)")
                for bi in range(times):
                    for unit in seg_units:
                        _exec(unit, bi)
        if PREDICTED:
            rec["predictions"] = list(PREDICTED)
    except Fail as e:
        rec["run"] = e.kind
        rec["why"] = str(e)
        log(f"  !! {e.kind}: {e}")
    except OSError as e:
        if peer_closed_error(e):
            rec["run"] = "peer_closed"
            rec["why"] = (f"the RPC peer closed the transport ({e}). "
                          "This is a protocol/connection outcome, not a runner crash")
            log(f"  !! peer_closed: {rec['why']}")
        else:
            rec["run"] = "setup_failed"
            rec["why"] = f"{type(e).__name__}: {e}"
            log(f"  !! setup_failed: {type(e).__name__}: {e}")
    except (xdr.XdrError, SD.Bad, KeyError, ValueError, struct.error) as e:
        rec["run"] = "setup_failed"
        rec["why"] = f"{type(e).__name__}: {e}"
        log(f"  !! setup_failed: {type(e).__name__}: {e}")
    finally:
        conns.close()
        listeners_close()
    if rec["run"] == "ok":
        grace = [(s["i"], st) for s in rec["steps"]
                 for st in s["distinct"]
                 if isinstance(st, str) and "GRACE" in st
                 and "GRACE" not in str(s.get("expect_reply") or "")]
        if grace:
            rec["run"] = "precondition_failed"
            rec["why"] = (f"it is inside grace - steps{[i for i, _ in grace]} got "
                          f"{sorted({st for _, st in grace})}. "
                          f"90 seconds have to pass after the server boots")
            log(f"  !! precondition_failed: {rec['why']}")
    rec["callbacks"] = {"answered": CB.get("answered", 0),
                        "stale_replies": CB.get("stale", 0),
                        "timedout": CB.get("timedout", False)}
    steps = rec["steps"]
    if rec["run"] == "ok":
        miss = [s for s in steps if not s["match"]]
        rec["drove_path"] = not miss
        rec["first_mismatch"] = (miss[0]["i"] if miss else None)
        rec["oracle_observed"] = [
            {"i": s["i"], "proc": s.get("proc"), "expect_reply": s.get("expect_reply"),
             "distinct": s.get("distinct"), "statuses": s.get("statuses"),
             "matched_expect": s.get("match")}
            for s in steps if s["i"] in ora]
    else:
        rec["drove_path"] = False
        rec["first_mismatch"] = len(steps)
        rec["oracle_observed"] = []
    return rec


COMPILE_PRIOR_RESPONSE = {
    "OP_CREATE_SESSION": ("clientid",),
    "OP_SETCLIENTID_CONFIRM": ("clientid", "confirm"),
    "OP_RENEW": ("clientid",),
    "OP_DESTROY_CLIENTID": ("clientid",),
    "OP_SEQUENCE": ("sessionid", "sequenceid"),
    "OP_DESTROY_SESSION": ("sessionid",),
    "OP_CLOSE": ("open_stateid",),
    "OP_OPEN_DOWNGRADE": ("open_stateid",),
    "OP_READ": ("open_stateid",),
    "OP_WRITE": ("open_stateid",),
    "OP_SETATTR": ("open_stateid",),
    "OP_COPY_NOTIFY": ("open_stateid",),
    "OP_COPY": ("open_stateid",),
    "OP_CLONE": ("open_stateid",),
    "OP_LOCKU": ("lock_stateid",),
    "OP_DELEGRETURN": ("deleg_stateid",),
}


def _compile_prior_response(ops):
    return sorted({field for row in (ops or [])
                   for field in COMPILE_PRIOR_RESPONSE.get(
                       str((row or {}).get("op") or ""), ())})


def _compile_state():
    return {
        "clientid": 1, "confirm": b"\0" * 8, "sequenceid": 1,
        "sessionid": b"\0" * 16,
        "open_stateid_seqid": 1, "open_stateid_other": b"\0" * 12,
        "lock_stateid_seqid": 1, "lock_stateid_other": b"\0" * 12,
        "deleg_stateid_seqid": 1, "deleg_stateid_other": b"\0" * 12,
    }


def compile_harness_requests(harness, sd, T, R):
    state_reset()
    STATE.update(_compile_state())
    identities = {row["name"]: row for row in harness.get("identity") or []}
    slots = sd.get("slots") or {}
    fh = b"\0" * 32
    rows = []
    for block in ("steps", "teardown", "contend"):
        hs, ss = harness.get(block) or [], sd.get(block) or []
        if len(hs) != len(ss):
            raise Fail("static_check_failed",
                       f"{block}: harness has {len(hs)} steps but the seed has {len(ss)}")
        for index, (step, seed_step) in enumerate(zip(hs, ss)):
            if step.get("action"):
                rows.append({"block": block, "step": index,
                             "action": step.get("action"), "built": False})
                continue
            ident = identities.get(step.get("as"))
            if ident is None:
                raise Fail("setup_failed",
                           f"{block}[{index}]: unknown identity {step.get('as')!r}")
            prog, proc = step.get("prog"), step.get("proc")
            ops = step.get("ops")
            if ops is not None:
                slot = (0, 1, 0) if any((o or {}).get("op") == "OP_SEQUENCE"
                                        for o in ops) else None
                args = fill_compound(T, R, prog, proc, seed_step.get("args") or {},
                                     ident, fh, slots, ops, fh_dir=fh, slot=slot,
                                     conn=step.get("conn"))
            else:
                args = fill(T, R, prog, proc, seed_step.get("args") or {},
                            ident, fh, slots, fh_dir=fh)
            argtype = T.proc(prog, proc)[3]
            try:
                wire = T.encode(argtype, args) if argtype else b""
            except Exception as exc:
                raise Fail("request_compile_failed",
                           f"{block}[{index}] {prog}:{proc}: {type(exc).__name__}: {exc}") from exc
            rows.append({"block": block, "step": index, "prog": prog,
                         "proc": proc, "bytes": len(wire), "built": True,
                         "prior_response_fields": _compile_prior_response(ops)})
    return rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("harness")
    ap.add_argument("seed")
    ap.add_argument("--server", default=LAB["server"])
    ap.add_argument("--in-export", default=LAB["in_export"])
    ap.add_argument("--in-export2", default=LAB.get("in_export2"))
    ap.add_argument("--out-of-export", default=LAB["out_of_export"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--compile-only", action="store_true")
    a = ap.parse_args(argv[1:])
    log = (lambda *x: None) if a.quiet else (lambda *x: print(*x))
    state_reset()
    try:
        _soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if _soft < _hard:
            resource.setrlimit(resource.RLIMIT_NOFILE, (_hard, _hard))
    except (OSError, ValueError):
        pass

    def emit(rec):
        if not a.out:
            return
        p = pathlib.Path(a.out)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(f"  !! could not make the result directory: {e}")
        for attempt, kw in ((1, {}), (2, {"default": repr})):
            try:
                p.write_text(json.dumps(rec, ensure_ascii=False, indent=1, **kw)
                             + "\n")
                if attempt == 2:
                    print("  !! the result held a value that cannot be serialised - it was written "
                          "as a repr instead (the measurement is not lost)")
                log(f"→ {p}")
                return
            except (TypeError, ValueError) as e:
                print(f"  !! could not write the result as JSON ({attempt}/2): "
                      f"{type(e).__name__}: {e}")
            except OSError as e:
                print(f"  !! could not write the result file: {type(e).__name__}: {e}")
                break
        try:
            p.write_text(json.dumps(
                {"cand_id": rec.get("cand_id"), "at": rec.get("at"),
                 "run": rec.get("run"), "drove_path": rec.get("drove_path"),
                 "first_mismatch": rec.get("first_mismatch"),
                 "why": "could not write the full result - this is the minimal record",
                 "emit_failed": True}, ensure_ascii=False, indent=1) + "\n")
            log(f"-> {p} (the minimal record)")
        except OSError as e:
            print(f"  !! could not write even the minimal record: {e}")

    cid = pathlib.Path(a.harness).stem
    try:
        harness = json.loads(pathlib.Path(a.harness).read_text())
        sd = json.loads(pathlib.Path(a.seed).read_text())
        T, R = SD.load()
        bad = SD.check(T, R, harness, sd)
    except Exception as e:
        tb = traceback.format_exc()
        print(f"  !! {type(e).__name__}: {e}\n{tb}")
        emit({"cand_id": cid, "at": now(), "steps": [], "teardown": [],
              "run": "setup_failed", "why": f"{type(e).__name__}: {e}",
              "traceback": tb,
              "drove_path": False, "first_mismatch": 0})
        return 2
    if bad:
        print(f"  {len(bad)} failed the static check - it is not run")
        for b in bad:
            print(f"    {b}")
        emit({"cand_id": harness.get("cand_id") or cid, "at": now(),
              "steps": [], "teardown": [], "run": "static_check_failed",
              "why": " | ".join(bad), "checks": bad,
              "drove_path": False, "first_mismatch": 0})
        return 2
    if a.compile_only:
        try:
            compiled = compile_harness_requests(harness, sd, T, R)
        except Exception as e:
            tb = traceback.format_exc()
            print(f"  !! request compile failed - {type(e).__name__}: {e}\n{tb}")
            emit({"cand_id": harness.get("cand_id") or cid, "at": now(),
                  "run": "request_compile_failed", "why": f"{type(e).__name__}: {e}",
                  "traceback": tb, "compiled": []})
            return 2
        emit({"cand_id": harness.get("cand_id") or cid, "at": now(),
              "run": "request_compile_ok", "compiled": compiled})
        return 0
    lab = Lab(a.server, a.in_export, a.out_of_export,
              harness["needs"]["export"], harness["needs"]["file"],
              in_export2=a.in_export2)
    log(f"── {harness['cand_id']}  {harness.get('class')}")
    try:
        rec = run(harness, sd, T, R, lab, log)
    except Exception as e:
        tb = traceback.format_exc()
        print(f"  !! the runner blew up - {type(e).__name__}: {e}\n{tb}")
        emit({"cand_id": harness["cand_id"], "at": now(), "steps": [],
              "teardown": [], "run": "runner_crashed",
              "why": f"{type(e).__name__}: {e}", "traceback": tb,
              "drove_path": False, "first_mismatch": 0})
        return 3
    log(f"=== run={rec['run']}  as the path says={rec['drove_path']}  "
        f"first mismatch={rec['first_mismatch']}")
    emit(rec)
    return 0 if rec["run"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
