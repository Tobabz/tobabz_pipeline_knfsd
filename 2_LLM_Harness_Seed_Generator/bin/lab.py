#!/usr/bin/env python3
import json
import os
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
S2 = HERE.parent
ROOT = S2.parent
LAB_JSON = pathlib.Path(os.environ.get(
    "LAB_JSON", ROOT / "0_Pipeline_Preparation" / "lab.json"))


def load():
    if not LAB_JSON.exists():
        raise FileNotFoundError(f"there is no lab definition: {LAB_JSON} (set it with LAB_JSON)")
    return json.loads(LAB_JSON.read_text())


def flat(d=None):
    d = d or load()
    t, e = d["topology"], d["export"]
    return {"server": t["server"], "in_export": t["in_export"],
            "in_export2": t.get("in_export2"),
            "out_of_export": t["out_of_export"], "export": e["path"],
            "file": e["file"],
            "files": e.get("files") or {"primary": e["file"]},
            "modes": e.get("modes") or {},
            "auth": e["auth"],
            "caller_name": e["caller_name"], "uid": e["uid"], "gid": e["gid"],
            "fh_methods": d["fh_methods"],
            "constraints": d.get("constraints") or [],
            "server_concurrency": d.get("server_concurrency") or {},
            "capabilities": d.get("capabilities") or {}}


def kernel_enabled(name, d=None):
    k = ((d or load()).get("kernels") or {}).get(name) or {}
    return bool(k.get("enabled", True))


ASSERT_KERNEL_ORDER = ("kasan", "kcsan")


def assert_kernel(d=None):
    ks = (d or load()).get("kernels") or {}
    live = [n for n in ASSERT_KERNEL_ORDER
            if ks.get(n) and not ks[n].get("gcov") and ks[n].get("enabled", True)]
    if live:
        return live[0]
    for n, k in sorted(ks.items()):
        if not k.get("gcov") and k.get("enabled", True):
            return n
    return None


def leak_kernel(d=None):
    ks = (d or load()).get("kernels") or {}
    for n, k in sorted(ks.items()):
        if k.get("kmemleak") and not k.get("gcov") and k.get("enabled", True):
            return n
    return None


def inject_kernel(d=None):
    ks = (d or load()).get("kernels") or {}
    for n, k in sorted(ks.items()):
        if k.get("fault_injection") and not k.get("gcov") and k.get("enabled", True):
            return n
    return None


def oracle_kernels(oracles):
    ks = load()["kernels"]
    need, unknown = set(), []
    _inj = [o for o in (oracles or []) if (o.get("kind") or "") == "inject"]
    if _inj:
        ik = inject_kernel()
        if ik:
            return [ik], []
        return [], [f"inject (no lab has fault injection on): "
                    f"{[o.get('target') for o in _inj]}"]
    for o in oracles or []:
        if (o.get("kind") or "") == "leak":
            lk = leak_kernel()
            if lk:
                need.add(lk)
            else:
                unknown.append("leak (no lab has kmemleak)")
            continue
        if (o.get("kind") or "") in ("assert", "probe"):
            a = assert_kernel()
            if a:
                need.add(a)
            else:
                unknown.append(f"assert (there is no lab to run it on): {o.get('predicate')}")
            continue
        if (o.get("kind") or "") != "sanitizer":
            continue
        m = o.get("match") or ""
        _m = m.lstrip().lower()
        hit = [n for n, k in ks.items() if not k.get("gcov")
               and any(_m.startswith(p.lower()) for p in k["oracle_match"])]
        if hit:
            need.update(hit)
        else:
            unknown.append(m)
    return sorted(need), unknown


def sha256():
    import hashlib
    return hashlib.sha256(LAB_JSON.read_bytes()).hexdigest()
