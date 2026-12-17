#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import threading
import time
import pathlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rpclib import (AUTH_SYS, NFS, NLM, PMAP, Conn, auth_sys, be32, call,
                    cred, getport, mark, opaque, one_shot)

MOUNT = 100005


def jsonable(value):
    if isinstance(value, bytes):
        return {"hex": value.hex()}
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value


def rpc_payload(reply: bytes) -> bytes | None:
    if not reply or reply.startswith(b"ERR:") or len(reply) < 28:
        return None
    body = reply[4:]
    if len(body) < 24:
        return None
    _xid, mtype, rstat = struct.unpack(">III", body[:12])
    if mtype != 1 or rstat != 0:
        return None
    vlen = struct.unpack(">I", body[16:20])[0]
    off = 20 + vlen + ((4 - vlen % 4) % 4)
    if len(body) < off + 4 or struct.unpack(">I", body[off:off + 4])[0] != 0:
        return None
    return body[off + 4:]


def take_opaque(body: bytes, off: int = 0) -> tuple[bytes, int]:
    if len(body) < off + 4:
        raise ValueError("short opaque length")
    n = struct.unpack(">I", body[off:off + 4])[0]
    end = off + 4 + n
    if len(body) < end:
        raise ValueError("short opaque body")
    return body[off + 4:end], end + ((4 - n % 4) % 4)


def nfs3_filehandle(server: str, export: str, name: str) -> bytes:
    port = getport(server, MOUNT, 3)
    if not port:
        raise RuntimeError("mountd v3 is not registered")
    auth = cred(AUTH_SYS, auth_sys(0, 0))
    rep = one_shot(server, mark(call(MOUNT, 3, 1, credential=auth,
                                     args=opaque(export.encode()))),
                   port=port, privileged=True, timeout=5)
    body = rpc_payload(rep)
    if not body or len(body) < 8 or struct.unpack(">I", body[:4])[0] != 0:
        raise RuntimeError("MOUNT v3 did not return a root file handle")
    root, _ = take_opaque(body, 4)
    rep = one_shot(server, mark(call(NFS, 3, 3, credential=auth,
                                     args=opaque(root) + opaque(name.encode()))),
                   port=2049, privileged=True, timeout=5)
    body = rpc_payload(rep)
    if not body or len(body) < 8 or struct.unpack(">I", body[:4])[0] != 0:
        raise RuntimeError(f"NFSv3 LOOKUP failed for {name!r}")
    fh, _ = take_opaque(body, 4)
    return fh


def pmap_set(version: int, port: int, set_mapping: bool) -> bool:
    proc = 1 if set_mapping else 2
    args = be32(NLM) + be32(version) + be32(6) + be32(port)
    body = rpc_payload(one_shot("127.0.0.1", mark(call(PMAP, 2, proc, args=args)),
                                port=111, privileged=False, timeout=3))
    return bool(body and len(body) >= 4 and struct.unpack(">I", body[:4])[0])


def parse_call(payload: bytes) -> tuple[int, int, bytes]:
    if len(payload) < 32:
        raise ValueError("short RPC call")
    xid, mtype, rpcvers, _prog, _vers, proc, _flavor, clen = struct.unpack(">8I", payload[:32])
    if mtype != 0 or rpcvers != 2:
        raise ValueError("not an RPCv2 call")
    off = 32 + clen + ((4 - clen % 4) % 4)
    if len(payload) < off + 8:
        raise ValueError("short RPC verifier")
    vlen = struct.unpack(">I", payload[off + 4:off + 8])[0]
    off += 8 + vlen + ((4 - vlen % 4) % 4)
    return xid, proc, payload[off:]


def rpc_success(xid: int) -> bytes:
    return mark(be32(xid) + be32(1) + be32(0) + be32(0) + be32(0) + be32(0))


class CallbackListener:
    def __init__(self, version: int, granted_res):
        self.version = version
        self.granted_res = granted_res
        self.events: list[dict] = []
        self.stop = threading.Event()
        self.old_port = getport("127.0.0.1", NLM, version) or 0
        self.kernel_owned = bool(self.old_port)
        if self.kernel_owned:
            self.port = self.old_port
            self.sock = None
            self.thread = None
            self.events.append({"listener": "kernel lockd", "port": self.old_port})
            return
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        if not pmap_set(version, self.port, True):
            self.sock.close()
            raise RuntimeError("local rpcbind rejected the NLM callback registration")
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2)
                try:
                    hdr = conn.recv(4)
                    if len(hdr) != 4:
                        continue
                    n = struct.unpack(">I", hdr)[0] & 0x7fffffff
                    data = b""
                    while len(data) < n:
                        part = conn.recv(n - len(data))
                        if not part:
                            break
                        data += part
                    xid, proc, args = parse_call(data)
                    cookie, _ = take_opaque(args)
                    self.events.append({"proc": proc, "cookie": cookie.hex(), "from": addr[0]})
                    conn.sendall(rpc_success(xid))
                    if proc == 10:
                        self.granted_res(cookie)
                except Exception as exc:
                    self.events.append({"error": f"{type(exc).__name__}: {exc}"})

    def close(self):
        if self.kernel_owned:
            return
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)
        pmap_set(self.version, self.port, False)
        if self.old_port:
            pmap_set(self.version, self.old_port, True)


class NlmScenario:
    def __init__(self, server: str, export: str, name: str, version: int,
                 release_path: str | None = None):
        sys.path.insert(0, "/tmp/xdrtab")
        import xdr
        self.tables = xdr.Tables("/tmp/xdrtab/nlm.json")
        self.server, self.version = server, version
        self.prog = {1: "nlm1", 3: "nlm3", 4: "nlm4"}[version]
        self.port = getport(server, NLM, version)
        if not self.port:
            raise RuntimeError(f"NLM v{version} is not registered")
        self.fh = nfs3_filehandle(server, export, name)
        if version in (1, 3):
            self.fh = self.fh[:32]
        self.caller = socket.gethostname().encode()
        self.events = []
        self.release_path = release_path

    def values(self, proc: str, owner: bytes = b"s0-owner", block: bool = False,
               cookie: bytes | None = None) -> dict:
        cookie = cookie or (b"s0-" + proc.encode() + os.urandom(2))
        out = {}
        for path, spec in self.tables.arg_paths(self.prog, proc).items():
            leaf = path.split(".")[-1]
            if leaf == "cookie": out[path] = cookie
            elif leaf in ("caller_name", "name"): out[path] = self.caller
            elif leaf == "fh": out[path] = self.fh
            elif leaf == "oh": out[path] = owner
            elif leaf in ("uppid", "svid"): out[path] = os.getpid()
            elif leaf == "l_offset": out[path] = 0
            elif leaf == "l_len": out[path] = 64
            elif leaf == "block": out[path] = block
            elif leaf == "exclusive": out[path] = True
            elif leaf == "reclaim": out[path] = False
            elif leaf == "state": out[path] = 1
            elif leaf == "private": out[path] = b"\0" * spec.get("size", 16)
            elif path == "test_stat": out[path] = {"stat": "LCK_GRANTED"}
            elif path == "stat" and spec.get("kind") == "union": out[path] = {"stat": "NLM4_GRANTED"}
            elif path == "stat.stat": out[path] = "NLM4_GRANTED" if self.version == 4 else "LCK_GRANTED"
            elif leaf == "mode": out[path] = "fsm_DRW"
            elif leaf == "access": out[path] = "fsa_RW"
            elif spec.get("kind") == "enum": out[path] = min(spec["domain"], key=spec["domain"].get)
            elif spec.get("kind") == "builtin": out[path] = False if spec.get("type") == "bool" else 0
            elif spec.get("kind") == "string": out[path] = self.caller
            else: out[path] = b""
        return out

    def send(self, proc: str, *, owner=b"s0-owner", block=False,
             cookie: bytes | None = None):
        _p, _v, number, argtype, rtype = self.tables.proc(self.prog, proc)
        vals = self.values(proc, owner, block, cookie)
        obj = self.tables.build_args(self.prog, proc, vals)[1]
        body = self.tables.encode(argtype, obj) if argtype else b""
        msg = mark(call(NLM, self.version, number,
                        credential=cred(AUTH_SYS, auth_sys(0, 0)), args=body))
        reply = one_shot(self.server, msg, port=self.port, privileged=True,
                         timeout=4)
        result = None
        payload = rpc_payload(reply)
        if payload is not None and rtype:
            try:
                result = jsonable(self.tables.decode(rtype, payload)[0])
            except Exception as exc:
                result = {"decode_error": f"{type(exc).__name__}: {exc}"}
        event = {"proc": proc, "number": number, "reply_bytes": len(reply),
                 "result": result,
                 "cookie": (cookie or vals.get("cookie", b"")).hex()}
        self.events.append(event)
        print(json.dumps(event, sort_keys=True), flush=True)
        return event

    def granted_res(self, cookie: bytes):
        self.send("GRANTED_RES", cookie=cookie)

    def run(self):
        listener = CallbackListener(self.version, self.granted_res)
        try:
            for proc in ("TEST", "TEST_MSG", "TEST_RES", "GRANTED", "GRANTED_MSG",
                         "GRANTED_RES", "CANCEL", "CANCEL_MSG", "CANCEL_RES",
                         "UNLOCK", "UNLOCK_MSG", "UNLOCK_RES"):
                self.send(proc)
            self.send("LOCK", owner=b"s0-held")
            self.send("LOCK", owner=b"s0-sync", block=True)
            self.send("LOCK_MSG", owner=b"s0-cancel", block=True)
            time.sleep(1)
            self.send("CANCEL_MSG", owner=b"s0-cancel", block=True)
            self.send("LOCK_MSG", owner=b"s0-wait", block=True)
            if self.release_path:
                pathlib.Path(self.release_path).touch()
            else:
                self.send("UNLOCK", owner=b"s0-held")
            time.sleep(4)
            self.send("UNLOCK_MSG", owner=b"s0-wait")
            if self.version in (3, 4):
                for proc in ("SHARE", "UNSHARE", "NM_LOCK", "FREE_ALL"):
                    self.send(proc)
            self.send("SM_NOTIFY")
        finally:
            listener.close()
        print(json.dumps({"callback_events": listener.events}, sort_keys=True))


def nfs4attrs_scenario(server: str, export: str, path: str):
    putrootfh, lookup, getattr = 24, 15, 9
    full_path = "/".join((export.strip("/"), path.strip("/")))
    prefix = be32(putrootfh)
    nops = 1
    for component in (p for p in full_path.split("/") if p):
        prefix += be32(lookup) + opaque(component.encode())
        nops += 1
    masks = {
        "acl": (1 << 12, 0),
        "owner-group-mode": (0, (1 << (33 - 32)) | (1 << (36 - 32)) |
                             (1 << (37 - 32))),
        "acl-owner-group-mode": (1 << 12, (1 << 1) | (1 << 4) | (1 << 5)),
    }
    auth = cred(AUTH_SYS, auth_sys(0, 0))
    for label, words in masks.items():
        bitmap = be32(len(words)) + b"".join(be32(word) for word in words)
        ops = prefix + be32(getattr) + bitmap
        args = opaque(b"s0-attrs") + be32(0) + be32(nops + 1) + ops
        rep = one_shot(server, mark(call(NFS, 4, 1, credential=auth, args=args)),
                       port=2049, privileged=True, timeout=5)
        payload = rpc_payload(rep)
        status = (struct.unpack(">I", payload[:4])[0]
                  if payload is not None and len(payload) >= 4 else None)
        print(json.dumps({"proc": "COMPOUND/GETATTR", "attributes": label,
                          "path": full_path, "reply_bytes": len(rep),
                          "compound_status": status}, sort_keys=True))


def nfs3_scenario(server: str, export: str):
    port = getport(server, MOUNT, 3)
    if not port:
        raise RuntimeError("mountd v3 is not registered")
    auth = cred(AUTH_SYS, auth_sys(0, 0))
    body = rpc_payload(one_shot(server, mark(call(MOUNT, 3, 1, credential=auth,
        args=opaque(export.encode()))), port=port, privileged=True, timeout=5))
    if not body or struct.unpack(">I", body[:4])[0] != 0:
        raise RuntimeError("MOUNT v3 failed")
    root, _ = take_opaque(body, 4)
    cases = []
    for mask in (0, 1, 2, 4, 8, 16, 31):
        cases.append(("ACCESS", 4, opaque(root) + be32(mask), {"mask": mask}))
    for cookie in (0, 1, 0xffffffffffffffff):
        for count in (0, 1, 64, 512, 4096, 65535):
            cases.append(("READDIR", 16, opaque(root) + struct.pack(">Q", cookie)
                          + b"\0" * 8 + be32(count), {"cookie": cookie, "count": count}))
        for count in (0, 64, 512, 4096, 65535):
            cases.append(("READDIRPLUS", 17, opaque(root) + struct.pack(">Q", cookie)
                          + b"\0" * 8 + be32(max(1, count // 2)) + be32(count),
                          {"cookie": cookie, "count": count}))
    for name, proc, args, detail in cases:
        rep = one_shot(server, mark(call(NFS, 3, proc, credential=auth, args=args)),
                       port=2049, privileged=True, timeout=4)
        print(json.dumps({"proc": name, "reply_bytes": len(rep), **detail}, sort_keys=True))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=("nlm", "nfs3", "nfs4attrs"))
    ap.add_argument("server")
    ap.add_argument("export")
    ap.add_argument("version_or_path", nargs="?")
    ap.add_argument("name", nargs="?", default="s0-nlm-file")
    ap.add_argument("--release")
    args = ap.parse_args()
    if args.kind == "nlm":
        try:
            version = int(args.version_or_path or "")
        except ValueError:
            version = 0
        if version not in (1, 3, 4):
            ap.error("nlm needs version 1, 3, or 4")
        NlmScenario(args.server, args.export, args.name, version,
                    args.release).run()
    elif args.kind == "nfs3":
        nfs3_scenario(args.server, args.export)
    else:
        nfs4attrs_scenario(args.server, args.export,
                           args.version_or_path or "s0-v4-dir/acl-owner")


if __name__ == "__main__":
    main()
