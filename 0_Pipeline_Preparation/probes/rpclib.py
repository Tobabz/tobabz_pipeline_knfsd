#!/usr/bin/env python3
import socket, struct, os, random, time, errno

NFS, NFSACL, NLM, NSM = 100003, 100227, 100021, 100024
AUTH_NULL, AUTH_SYS, AUTH_SHORT, RPCSEC_GSS, AUTH_TLS = 0, 1, 2, 6, 7

be32 = lambda v: struct.pack(">I", v & 0xFFFFFFFF)


def opaque(b: bytes) -> bytes:
    return be32(len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)


def auth_sys(uid=0, gid=0, gids=(), machine=b"probe", stamp=0) -> bytes:
    body = be32(stamp) + opaque(machine) + be32(uid) + be32(gid) + be32(len(gids))
    for g in gids:
        body += be32(g)
    return body


def cred(flavor=AUTH_NULL, body=b"") -> bytes:
    return be32(flavor) + opaque(body)


def call(prog, vers, proc, credential=None, verifier=None, args=b"", xid=None,
         rpcvers=2, msgtype=0) -> bytes:
    xid = random.getrandbits(32) if xid is None else xid
    c = cred() if credential is None else credential
    v = cred() if verifier is None else verifier
    return (be32(xid) + be32(msgtype) + be32(rpcvers) + be32(prog) + be32(vers)
            + be32(proc) + c + v + args)


def mark(payload: bytes, last=True, length=None) -> bytes:
    n = len(payload) if length is None else length
    return struct.pack(">I", (0x80000000 if last else 0) | (n & 0x7FFFFFFF)) + payload


def _fam(addr):
    return socket.AF_INET6 if addr and ":" in addr else socket.AF_INET


class Conn:
    _REBIND = (errno.EADDRINUSE, errno.EADDRNOTAVAIL)

    def __init__(self, dst, port=2049, src_ip=None, privileged=True, timeout=3.0):
        fam = _fam(src_ip or dst)
        self.bound_port = None
        if not (src_ip or privileged):
            self.s = socket.socket(fam, socket.SOCK_STREAM)
            self.s.settimeout(timeout)
            self.s.connect((dst, port))
            return

        bind_ip = src_ip or ("::" if _fam(dst) == socket.AF_INET6 else "0.0.0.0")
        err = None
        for _ in range(40):
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            p = random.randint(600, 1023) if privileged else 0
            try:
                s.bind((bind_ip, p))
                s.connect((dst, port))
            except OSError as e:
                s.close()
                err = e
                if e.errno in self._REBIND:
                    continue
                raise
            self.s = s
            self.bound_port = s.getsockname()[1]
            return

        raise OSError(
            f"after 40 tries from a privileged port (600-1023) of source {bind_ip} it "
            f"could not connect to {dst}:{port} (last: {err}) - it is not sent from an "
            f"unprivileged port instead. That would break the premise of a decision keyed on the port "
            f"")

    def send(self, b):
        self.s.sendall(b)
        return self

    def send_slow(self, b, chunk=1, delay=0.01):
        for i in range(0, len(b), chunk):
            self.s.sendall(b[i:i + chunk])
            time.sleep(delay)
        return self

    def recv(self, n=65536):
        try:
            return self.s.recv(n)
        except (socket.timeout, OSError):
            return b""

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def one_shot(dst, payload, port=2049, src_ip=None, privileged=True, read=True, timeout=3.0):
    try:
        with Conn(dst, port, src_ip, privileged, timeout) as c:
            c.send(payload)
            return c.recv() if read else b""
    except OSError as e:
        return b"ERR:" + str(e).encode()


def decode_reply(b: bytes):
    if not b or b.startswith(b"ERR:"):
        return (b.decode(errors="replace") if b else "no-reply"), len(b)
    body = b[4:]
    if len(body) < 12:
        return "short", len(b)
    xid, mtype, rstat = struct.unpack(">III", body[:12])
    if mtype != 1:
        return f"not-reply(mtype={mtype})", len(b)
    if rstat == 1:
        if len(body) < 16:
            return "denied", len(b)
        why = struct.unpack(">I", body[12:16])[0]
        if why == 1 and len(body) >= 20:
            return f"denied:auth={struct.unpack('>I', body[16:20])[0]}", len(b)
        return f"denied:rpc_mismatch" if why == 0 else f"denied:{why}", len(b)
    if len(body) < 20:
        return "accepted:short", len(b)
    vlen = struct.unpack(">I", body[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if len(body) < off + 4:
        return "accepted:short", len(b)
    st = struct.unpack(">I", body[off:off + 4])[0]
    names = {0: "SUCCESS", 1: "PROG_UNAVAIL", 2: "PROG_MISMATCH", 3: "PROC_UNAVAIL",
             4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"}
    return "accepted:" + names.get(st, str(st)), len(b)


PMAP = 100000

def udp_one_shot(dst, payload, port, src_ip=None, privileged=True, timeout=3.0):
    s = socket.socket(_fam(src_ip or dst), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if src_ip or privileged:
            for _ in range(40):
                try:
                    s.bind((src_ip or ("::" if _fam(dst) == socket.AF_INET6 else "0.0.0.0"),
                            random.randint(600, 1023) if privileged else 0))
                    break
                except OSError:
                    continue
        s.sendto(payload, (dst, port))
        try:
            return s.recv(65536)
        except (socket.timeout, OSError):
            return b""
    except OSError as e:
        return b"ERR:" + str(e).encode()
    finally:
        s.close()


def getport(dst, prog, vers, proto="tcp", src_ip=None, timeout=3.0):
    args = be32(prog) + be32(vers) + be32(6 if proto == "tcp" else 17) + be32(0)
    rep = one_shot(dst, mark(call(PMAP, 2, 3, args=args)), port=111, src_ip=src_ip,
                   privileged=False, timeout=timeout)
    if not rep or rep.startswith(b"ERR:") or len(rep) < 32:
        return None
    body = rep[4:]
    vlen = struct.unpack(">I", body[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if len(body) < off + 8 or struct.unpack(">I", body[off:off + 4])[0] != 0:
        return None
    p = struct.unpack(">I", body[off + 4:off + 8])[0]
    return p or None


def getaddr(dst, prog, vers, netid="tcp6", src_ip=None, timeout=3.0):
    args = be32(prog) + be32(vers) + opaque(netid.encode()) + opaque(b"") + opaque(b"")
    msg = call(PMAP, 3, 3, args=args)
    if netid.startswith("udp"):
        rep = udp_one_shot(dst, msg, 111, src_ip=src_ip, privileged=False,
                           timeout=timeout)
        body = rep or b""
    else:
        rep = one_shot(dst, mark(msg), port=111, src_ip=src_ip, privileged=False,
                       timeout=timeout)
        body = (rep or b"")[4:]
    if not rep or rep.startswith(b"ERR:") or len(body) < 28:
        return None
    vlen = struct.unpack(">I", body[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if len(body) < off + 8 or struct.unpack(">I", body[off:off + 4])[0] != 0:
        return None
    slen = struct.unpack(">I", body[off + 4:off + 8])[0]
    if slen == 0 or len(body) < off + 8 + slen or slen > 128:
        return None
    ua = body[off + 8:off + 8 + slen].decode("ascii", "replace")
    parts = ua.rsplit(".", 2)
    if len(parts) != 3:
        return None
    try:
        hi, lo = int(parts[1]), int(parts[2])
    except ValueError:
        return None
    p = hi * 256 + lo
    return p if 0 < p < 65536 else None
