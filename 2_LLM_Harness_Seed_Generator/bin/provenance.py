#!/usr/bin/env python3
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
S2 = HERE.parent
ROOT = S2.parent

BUILDER_PARTS = (
    "bin/build_harness.py",
    "bin/gen_prompts.py",
    "bin/lab.py",
    "bin/nfs4_tables.py",
    "bin/provenance.py",
    "bin/rfc_xdr.py",
    "bin/rpclib.py",
    "bin/run_gen.sh",
    "bin/seed.py",
    "bin/xdr.py",
    "bin/xdr_tables.py",
    "schemas/gen.json",
    "agents/gen/AGENTS.md",
    "xdr/field_roles.json",
    "bin/assert_oracle.py",
)

# The LangChain/LangGraph runtime behind the run_gen.sh shim makes the call.
LANGORCH_PARTS = (
    "langorch/__init__.py",
    "langorch/__main__.py",
    "langorch/app.py",
    "langorch/cli.py",
    "langorch/config.py",
    "langorch/graph.py",
    "langorch/llm.py",
    "langorch/runner.py",
    "langorch/tracing.py",
)

TABLE_DIR = "out/xdr"
LAB_PARTS = ("0_Pipeline_Preparation/lab.json",)


def _h(paths, base):
    g = hashlib.sha256()
    for rel in paths:
        p = base / rel
        g.update(rel.encode())
        g.update(p.read_bytes() if p.exists() else b"<missing>")
    return "sha256:" + g.hexdigest()[:16]


def builder_id():
    g = hashlib.sha256()
    g.update(_h(BUILDER_PARTS, S2).encode())
    g.update(_h(LANGORCH_PARTS, ROOT).encode())
    return "sha256:" + g.hexdigest()[:16]


def s2_answer(answer):
    import shutil
    a = pathlib.Path(answer)
    snap = a.parent / "s2_answer" / a.name
    if snap.is_file():
        return snap
    if not a.is_file():
        return a
    try:
        snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(a, snap)
    except OSError:
        return a
    return snap


def attempt_stamp(answer):
    import hashlib
    a = s2_answer(answer)
    sha = ("sha256:" + hashlib.sha256(a.read_bytes()).hexdigest()[:16]
           if a.is_file() else "no-answer")
    return "|".join([builder_id(), lab_version(), sha])


def table_version():
    d = S2 / TABLE_DIR
    rels = sorted(f"{TABLE_DIR}/{p.name}" for p in d.glob("*.json")) if d.is_dir() else []
    if not rels:
        return "sha256:no-tables"
    return _h(rels, S2)


def lab_version():
    import json as _json
    p = ROOT / LAB_PARTS[0]
    if not p.exists():
        return "sha256:no-lab"

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not k.startswith("_")}
        if isinstance(o, list):
            return [strip(x) for x in o]
        return o

    sem = _json.dumps(strip(_json.loads(p.read_text(encoding="utf-8"))),
                      sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    g = hashlib.sha256()
    g.update(LAB_PARTS[0].encode())
    g.update(sem.encode("utf-8"))
    return "sha256:" + g.hexdigest()[:16]


def stamp():
    return {"s2_builder": builder_id(), "table_version": table_version(),
            "lab_version": lab_version()}


def s0_map_version():
    import importlib.util
    p = ROOT / "1_LLM_With_Static_Analyzer" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s1_provenance", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.map_version()


def _map_row_stale(fact):
    if not fact:
        return None
    import importlib.util
    p = ROOT / "1_LLM_With_Static_Analyzer" / "bin" / "pool.py"
    spec = importlib.util.spec_from_file_location("_s1_pool", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.check_map({"fact": fact})


def admit(harness):
    run = harness.get("run") or {}
    cur = stamp()
    for k, v in cur.items():
        got = run.get(k)
        if got is None:
            return False, (f"the harness has no {k} - it has to be made again with build_harness.py "
                           f"(now {v})")
        if got != v:
            return False, (f"{k} differs (the harness has {got} != the current {v}) - "
                           f"it has to be made again")
    got = run.get("map_version")
    if got is None:
        return False, ("the harness has no map_version - there is no telling when the S0 map changes. "
                       "It has to be made again with build_harness.py")
    cur = s0_map_version()
    if got != cur:
        bad = _map_row_stale(run.get("fact"))
        if bad is None:
            return False, (f"the S0 map changed (the harness has {got} != the current {cur}) - "
                           f"this harness has no `fact` snapshot, so the row comparison cannot "
                           f"be made. It has to be made again with build_harness.py")
        if bad:
            return False, (f"the S0 map changed and **the facts of that row changed too** "
                           f"({'; '.join(bad)[:200]}) - it has to be run again from S1")
        return True, (f"ok (the map hash differs but the row comparison makes them the same: "
                      f"{got} → {cur})")
    return True, "ok"


def main(argv):
    if len(argv) > 1 and argv[1] == "admit":
        h = json.loads(pathlib.Path(argv[2]).read_text())
        ok, why = admit(h)
        print(f"{'ok' if ok else 'no'}: {why}")
        return 0 if ok else 1
    for k, v in stamp().items():
        print(f"{k:16s} {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
