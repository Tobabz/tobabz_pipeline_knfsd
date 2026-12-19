import datetime
import hashlib
import json
import os
import pathlib

S1 = pathlib.Path(__file__).resolve().parent.parent
PREP = S1.parent / "0_Pipeline_Preparation"

BUILDER_PARTS = (
    "bin/bundle.py",
    "bin/cfuncs.py",
    "bin/contracts.json",
    "bin/run_codex.sh",
    "bin/run_hunters.sh",
    "prompts/triage.md",
    "prompts/hunt.md",
    "schemas/triage.json",
    "schemas/hunt.json",
    "agents/common.md",
    "agents/triage/AGENTS.md",
    "agents/memory/AGENTS.md",
    "agents/lifetime/AGENTS.md",
    "agents/concurrency/AGENTS.md",
)

# The LangChain/LangGraph runtime behind the run_codex.sh shim decides how a
# call is made just as much as the shim does, so it is part of the builder id.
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
ROOT = S1.parent

TOOLS_PARTS = (
    "bin/cite.py",
    "bin/pool.py",
    "bin/provenance.py",
    "bin/run_s1.sh",
    "bin/stamp_run.py",
    "bin/verify.py",
)

S0_TOOLS_PARTS = (
    "bin/surface.py",
    "bin/scopelib.py",
    "bin/verify.py",
    "bin/04_gcov.sh",
    "bin/09_async_entry.sh",
    "bin/07_coverage.sh",
)

S0_PARTS = ("scope.json", "surface.jsonl", "evidence/edges.jsonl", "async_entry.json",
            "evidence/ql/MANIFEST.json")


def _h(paths, base):
    g = hashlib.sha256()
    for rel in paths:
        p = base / rel
        g.update(rel.encode())
        g.update(p.read_bytes() if p.exists() else b"<missing>")
    return "sha256:" + g.hexdigest()[:16]


def builder_id():
    g = hashlib.sha256()
    g.update(_h(BUILDER_PARTS, S1).encode())
    g.update(_h(LANGORCH_PARTS, ROOT).encode())
    return "sha256:" + g.hexdigest()[:16]


def tools_version():
    g = hashlib.sha256()
    g.update(_h(TOOLS_PARTS, S1).encode())
    g.update(_h(S0_TOOLS_PARTS, PREP).encode())
    return "sha256:" + g.hexdigest()[:16]


def map_version():
    return _h(S0_PARTS, PREP)


def _abort_if_drifted(prev, p):
    if os.environ.get("PROV_ALLOW_DRIFT") == "1":
        return
    cur = {"builder": builder_id(), "map_version": map_version()}
    for k, b in cur.items():
        a = prev.get(k)
        if a and a != b:
            raise SystemExit(
                f"the provenance changed: {k} of {p}\n"
                f"  then {a}\n  now {b}\n"
                f"  this output was made with **different code and a different map**. Overwriting it lets\n"
                f" stale output pass verification. Do one of the two:\n"
                f"    - remove that stage's output in that round and run it again\n"
                f"    - put the code back to that stamp\n"
                f"  If you mean to throw it away, pass PROV_ALLOW_DRIFT=1.")


def stamp(out_dir, stage, label="experiment", **extra):
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    p = out / "run.json"
    d = json.loads(p.read_text()) if p.exists() else {}
    if d:
        _abort_if_drifted(d, p)
    d.setdefault("created_at", datetime.datetime.now().astimezone().isoformat())
    d.update(
        {
            "stage": stage,
            "label": label,
            "builder": builder_id(),
            "tools_version": tools_version(),
            "map_version": map_version(),
            "updated_at": datetime.datetime.now().astimezone().isoformat(),
        }
    )
    d.update({k: v for k, v in extra.items() if v is not None})
    p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n")
    return d


UNSTAMPED = "sha256:unstamped-retrofit"


def retro_stamp(out_dir, stage, why, **extra):
    d = stamp(out_dir, stage, "experiment", retro=True, retro_why=why, **extra)
    p = pathlib.Path(out_dir) / "run.json"
    d["builder"] = UNSTAMPED
    d["map_version"] = UNSTAMPED
    p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n")
    return d


def read(out_dir):
    p = pathlib.Path(out_dir) / "run.json"
    return json.loads(p.read_text()) if p.exists() else None


def admit(out_dir):
    d = read(out_dir)
    if d is None:
        return False, "there is no run.json - a run of unknown provenance does not go into the pool"
    if d.get("label") != "production":
        return False, f"label={d.get('label')!r} - only a real run goes into the pool"
    b = builder_id()
    if d.get("builder") != b:
        return False, (
            f"the assembler changed (the run had {d.get('builder')} != the current {b}) - "
            "the bundles and prompts are different, so **the model has to be called again**"
        )
    m = map_version()
    if d.get("map_version") != m:
        return False, (
            f"the S0 map changed (the run had {d.get('map_version')} != the current {m}) - "
            "the `fact` is stale"
        )
    return True, "ok"


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        for d in sys.argv[1:]:
            ok, why = admit(d)
            print(f"{'allowed' if ok else 'refused'}  {d}\n        {why}")
    else:
        print(f"builder       {builder_id()}   ({len(BUILDER_PARTS) + len(LANGORCH_PARTS)} files that decide the model call, blocking)")
        print(f"tools_version {tools_version()}   (verdict and check "
              f"files: S1 {len(TOOLS_PARTS)} + S0 {len(S0_TOOLS_PARTS)}, recorded only)")
        print(f"map_version   {map_version()}   (the S0 output, blocking)")
