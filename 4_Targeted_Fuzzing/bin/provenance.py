#!/usr/bin/env python3
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
S4 = HERE.parent
ROOT = S4.parent

BUILDER_PARTS = (
    "bin/fuzz.sh",
    "bin/mutate.py",
    "bin/oracle.py",
    "bin/leak_slab.sh",
)


def _h(paths, base):
    g = hashlib.sha256()
    for rel in paths:
        p = base / rel
        g.update(rel.encode())
        g.update(p.read_bytes() if p.exists() else b"<missing>")
    return "sha256:" + g.hexdigest()[:16]


def builder_id():
    return _h(BUILDER_PARTS, S4)


def builder_files():
    out = {}
    for rel in BUILDER_PARTS:
        p = S4 / rel
        out[rel.split("/")[-1]] = (
            "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()[:16]
            if p.exists() else "none:missing")
    return out


def _s3():
    import importlib.util
    p = ROOT / "3_LLM_Product_Testing" / "bin" / "provenance.py"
    spec = importlib.util.spec_from_file_location("_s3_provenance", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def fixture_reset(kernel=None):
    import os
    tag = os.environ.get("LAB_WORKER_TAG") or kernel or ""
    if not tag:
        return "none:no-kernel"
    p = ROOT / "0_Pipeline_Preparation/work/vm" / f"frozen-{tag}.json"
    if not p.is_file():
        return "none:no-frozen-image"
    try:
        b = p.read_bytes()
    except OSError:
        return "none:unreadable"
    return "sha256:" + hashlib.sha256(b).hexdigest()[:16]


def stamp(harness=None, kernel=None):
    import time
    s3 = _s3()
    st = {
        "s4_builder": builder_id(),
        "s4_builder_files": builder_files(),
        "s3_runner": s3.runner_id(),
        "map_version": s3._s1().map_version(),
        "lab_version": s3._s2().lab_version(),
        "fixture_reset": fixture_reset(kernel),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "_why": "fixing the variant generator or the oracle changes s4_builder, which shows an old result "
                "to be stale. The runner has to be S3's as it is, so s3_runner is "
                "written down too.",
    }
    if kernel:
        st["kernel"] = kernel
    if harness:
        st["harness_sha256"] = s3.sha_file(harness)
        try:
            h = json.loads(pathlib.Path(harness).read_text())
            st["harness_run"] = {k: v for k, v in (h.get("run") or {}).items()
                                 if k in ("s2_builder", "table_version",
                                          "lab_version", "map_version")}
            st["harness_meaning"] = "sha256:" + hashlib.sha256(json.dumps(
                {k: v for k, v in h.items() if k != "run"},
                sort_keys=True, ensure_ascii=False).encode()
            ).hexdigest()[:16]
        except (OSError, ValueError):
            st["harness_run"] = None
    return st


def main(argv):
    if len(argv) > 1 and argv[1] == "stamp":
        print(json.dumps(stamp(*argv[2:]), ensure_ascii=False))
        return 0
    print(f"s4_builder       {builder_id()}")
    print(f"s3_runner        {_s3().runner_id()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
