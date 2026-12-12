#!/usr/bin/env python3
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
S3 = HERE.parent
ROOT = S3.parent

RUNNER_PARTS = (
    "bin/measure.sh",
    "bin/run_harness.py",
    "bin/gcov_calls.py",
    "bin/gate.sh",
    "../bin/codex_call.py",
    "bin/s3_order.py",
    "bin/s3_judge.py",
    "bin/trace_marker_server.py",
    "agents/judge/AGENTS.md",
    "../1_LLM_With_Static_Analyzer/agents/sources.md",
    "schemas/judge.json",
)
def _h(paths, base):
    g = hashlib.sha256()
    for rel in paths:
        p = base / rel
        g.update(rel.encode())
        g.update(p.read_bytes() if p.exists() else b"<missing>")
    return "sha256:" + g.hexdigest()[:16]


def sha_file(p):
    p = pathlib.Path(p)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return "sha256:" + h.hexdigest()[:16]


def runner_id():
    return _h(RUNNER_PARTS, S3)


def _s1():
    import importlib.util
    p = ROOT / "1_LLM_With_Static_Analyzer" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s1_provenance", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _s2():
    import importlib.util
    p = ROOT / "2_LLM_Harness_Seed_Generator" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s2_provenance", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def transcript_stamp(harness=None, seed=None, kernel=None):
    import time
    st = {
        "s3_runner": runner_id(),
        "map_version": _s1().map_version(),
        "lab_version": _s2().lab_version(),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "_why": "**which code made this transcript from which input.** Fixing the runner changes "
                "s3_runner, which shows an old transcript to be stale.",
    }
    if kernel:
        st["kernel"] = kernel
    if harness:
        st["harness_sha256"] = sha_file(harness)
        try:
            h = json.loads(pathlib.Path(harness).read_text())
            st["harness_run"] = {k: v for k, v in (h.get("run") or {}).items()
                                 if k in ("s2_builder", "table_version",
                                          "lab_version", "map_version")}
        except (OSError, ValueError):
            st["harness_run"] = None
    if seed:
        st["seed_sha256"] = sha_file(seed)
    return st


def main(argv):
    if len(argv) > 2 and argv[1] == "transcript":
        print(json.dumps(transcript_stamp(*argv[2:]), ensure_ascii=False))
        return 0
    print(f"s3_runner        {runner_id()}")
    print(f"map_version      {_s1().map_version()}")
    print(f"lab_version      {_s2().lab_version()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
