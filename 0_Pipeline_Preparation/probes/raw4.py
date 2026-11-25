#!/usr/bin/env python3
import sys, os, struct, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rpclib import NFS, AUTH_SYS, auth_sys, cred, call, mark, opaque, be32, Conn

SRV = sys.argv[1] if len(sys.argv) > 1 else "10.0.0.1"
SRC = sys.argv[2] if len(sys.argv) > 2 else None

OP = dict(ACCESS=3, CLOSE=4, COMMIT=5, CREATE=6, GETATTR=9, GETFH=10, LINK=11,
          LOCK=12, LOCKT=13, LOCKU=14, LOOKUP=15, LOOKUPP=16, NVERIFY=17, OPEN=18,
          PUTFH=22, PUTROOTFH=24, READ=25, READDIR=26, READLINK=27, REMOVE=28,
          RENAME=29, RESTOREFH=31, SAVEFH=32, SECINFO=33, SETATTR=34, VERIFY=37,
          WRITE=38, BACKCHANNEL_CTL=40, EXCHANGE_ID=42, CREATE_SESSION=43,
          DESTROY_SESSION=44, FREE_STATEID=45, GET_DIR_DELEGATION=46,
          RECLAIM_COMPLETE=58, SECINFO_NO_NAME=52, SEQUENCE=53, TEST_STATEID=56,
          DESTROY_CLIENTID=57, GETXATTR=72, SETXATTR=73, LISTXATTRS=74, REMOVEXATTR=75)

log = []
def note(what, detail=""):
    log.append((what, detail)); print(f"  {what:26} {detail}", flush=True)


def compound(ops_blob, nops, minor=1, tag=b""):
    return opaque(tag) + be32(minor) + be32(nops) + ops_blob


def send(conn, args, xid=None):
    conn.send(mark(call(NFS, 4, 1, credential=cred(AUTH_SYS, auth_sys(0, 0)), args=args, xid=xid)))
    return conn.recv()


def rbody(rep):
    if not rep or len(rep) < 32:
        return None
    b = rep[4:]
    if struct.unpack(">I", b[8:12])[0] != 0:
        return None
    vlen = struct.unpack(">I", b[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if struct.unpack(">I", b[off:off + 4])[0] != 0:
        return None
    return b[off + 4:]


def main():
    try:
        c = Conn(SRV, 2049, SRC, privileged=True, timeout=5.0)
    except OSError as e:
        note("connection failed", str(e)); return

    owner = b"raw4-" + os.urandom(4).hex().encode()
    eid = (be32(OP["EXCHANGE_ID"])
           + be32(0) + be32(int(time.time()))
           + opaque(owner)
           + be32(0)
           + be32(0)
           + be32(0))
    rep = send(c, compound(eid, 1))
    body = rbody(rep)
    if not body:
        note("EXCHANGE_ID", "no reply or refused - skipping the rest"); c.close(); return
    try:
        p = 4
        tl = struct.unpack(">I", body[p:p+4])[0]; p += 4 + tl + ((4 - tl % 4) % 4)
        p += 4
        p += 4
        st = struct.unpack(">I", body[p:p+4])[0]; p += 4
        if st != 0:
            note("EXCHANGE_ID", f"status={st}"); c.close(); return
        clientid = body[p:p+8]; p += 8
        seqid = body[p:p+4]; p += 4
        note("EXCHANGE_ID", f"clientid={clientid.hex()}")
    except (struct.error, IndexError) as e:
        note("EXCHANGE_ID parse failed", str(e)); c.close(); return

    chan = (be32(0) + be32(65536) + be32(65536) + be32(65536) + be32(128) + be32(8) + be32(0))
    cs = (be32(OP["CREATE_SESSION"]) + clientid + seqid + be32(0)
          + chan + chan + be32(0)
          + be32(1) + be32(0))
    body = rbody(send(c, compound(cs, 1)))
    sessionid = None
    if body:
        try:
            p = 4
            tl = struct.unpack(">I", body[p:p+4])[0]; p += 4 + tl + ((4 - tl % 4) % 4)
            p += 8
            st = struct.unpack(">I", body[p:p+4])[0]; p += 4
            if st == 0:
                sessionid = body[p:p+16]
                note("CREATE_SESSION", f"sessionid={sessionid.hex()[:16]}…")
            else:
                note("CREATE_SESSION", f"status={st}")
        except (struct.error, IndexError):
            note("CREATE_SESSION parse failed")
    if not sessionid:
        note("no session", "trying only what can be sent without SEQUENCE")

    seq = [1]
    def SEQ():
        if not sessionid:
            return b"", 0
        s = be32(OP["SEQUENCE"]) + sessionid + be32(seq[0]) + be32(0) + be32(0) + be32(0)
        seq[0] += 1
        return s, 1

    sq, n = SEQ()
    if n:
        send(c, compound(sq + be32(OP["RECLAIM_COMPLETE"]) + be32(0), n + 1))
        note("RECLAIM_COMPLETE", "sent")

    def go(label, blob, nops, minor=1):
        sq, n = SEQ()
        rep = send(c, compound(sq + blob, n + nops, minor=minor))
        note(label, "reply " + (f"{len(rep)}B" if rep else "none"))

    sq, n = SEQ()
    rep = send(c, compound(sq + be32(OP["PUTROOTFH"]) + be32(OP["GETFH"]), n + 2))
    note("PUTROOTFH+GETFH", "reply " + (f"{len(rep)}B" if rep else "none"))

    go("LOOKUPP", be32(OP["PUTROOTFH"]) + be32(OP["LOOKUPP"]), 2)

    go("SECINFO", be32(OP["PUTROOTFH"]) + be32(OP["SECINFO"]) + opaque(b"nosuch"), 2)
    go("SECINFO_NO_NAME", be32(OP["PUTROOTFH"]) + be32(OP["SECINFO_NO_NAME"]) + be32(0), 2)

    go("GETXATTR", be32(OP["PUTROOTFH"]) + be32(OP["GETXATTR"]) + opaque(b"user.probe"), 2, minor=2)
    go("LISTXATTRS", be32(OP["PUTROOTFH"]) + be32(OP["LISTXATTRS"]) + be32(0) + be32(0) + be32(8192), 2, minor=2)
    go("REMOVEXATTR", be32(OP["PUTROOTFH"]) + be32(OP["REMOVEXATTR"]) + opaque(b"user.probe"), 2, minor=2)

    go("SETXATTR", be32(OP["PUTROOTFH"]) + be32(OP["SETXATTR"]) + be32(0)
       + opaque(b"user.probe") + opaque(b"v"), 2, minor=2)

    _nt = be32(0)
    _tm = be32(0) + be32(0) + be32(0)
    go("GET_DIR_DELEGATION", be32(OP["PUTROOTFH"]) + be32(OP["GET_DIR_DELEGATION"])
       + be32(0) + _nt + _tm + _tm + _nt + _nt, 2)
    go("TEST_STATEID", be32(OP["TEST_STATEID"]) + be32(1) + be32(0) + b"\0" * 12, 1)
    go("TEST_STATEID(empty array)", be32(OP["TEST_STATEID"]) + be32(0), 1)
    go("FREE_STATEID", be32(OP["FREE_STATEID"]) + be32(0) + b"\0" * 12, 1)
    go("BACKCHANNEL_CTL", be32(OP["BACKCHANNEL_CTL"]) + be32(0) + be32(0), 1)
    go("NVERIFY", be32(OP["PUTROOTFH"]) + be32(OP["NVERIFY"]) + be32(0) + opaque(b""), 2)
    go("VERIFY", be32(OP["PUTROOTFH"]) + be32(OP["VERIFY"]) + be32(0) + opaque(b""), 2)
    go("RESTOREFH(with no SAVEFH)", be32(OP["RESTOREFH"]), 1)
    go("opnum out of range", be32(9999), 1)

    if sessionid:
        sq, n = SEQ()
        send(c, compound(sq + be32(OP["DESTROY_SESSION"]) + sessionid, n + 1))
        note("DESTROY_SESSION", "sent")
        send(c, compound(be32(OP["DESTROY_CLIENTID"]) + clientid, 1))
        note("DESTROY_CLIENTID", "sent")
    c.close()
    print(f"\n{len(log)} steps in total", file=sys.stderr)


if __name__ == "__main__":
    main()
