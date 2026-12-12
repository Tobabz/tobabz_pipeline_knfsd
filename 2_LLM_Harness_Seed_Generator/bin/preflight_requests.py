#!/usr/bin/env python3
import argparse
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
S3_RUNNER = ROOT / "3_LLM_Product_Testing" / "bin" / "run_harness.py"
spec = importlib.util.spec_from_file_location("_request_runner", S3_RUNNER)
RUNNER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RUNNER)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("gen")
    a = ap.parse_args(argv)
    gen = pathlib.Path(a.gen).resolve()
    out = gen / "out" / "request_preflight"
    errors = gen / "out" / "pipeline_error"
    out.mkdir(parents=True, exist_ok=True)
    errors.mkdir(parents=True, exist_ok=True)
    for stale in errors.glob("*.request_compile.json"):
        stale.unlink()
    T, R = RUNNER.SD.load()
    failed = 0
    for hp in sorted((gen / "harness").glob("*.json")):
        cid = hp.stem
        sp = gen / "seeds" / cid / "0001.json"
        try:
            harness = json.loads(hp.read_text())
            seed = json.loads(sp.read_text())
            bad = RUNNER.SD.check(
                T, R, harness, seed,
                compile_requests=RUNNER.compile_harness_requests)
            if bad:
                raise RUNNER.Fail("static_check_failed", " | ".join(bad))
            rows = RUNNER.compile_harness_requests(harness, seed, T, R)
            rec = {"cand_id": cid, "ok": True, "requests": rows}
        except Exception as exc:
            failed += 1
            rec = {"cand_id": cid, "ok": False,
                   "error": f"{type(exc).__name__}: {exc}"}
            (errors / f"{cid}.request_compile.json").write_text(
                json.dumps(rec, ensure_ascii=False, indent=1) + "\n")
        (out / f"{cid}.json").write_text(
            json.dumps(rec, ensure_ascii=False, indent=1) + "\n")
    print(f"request preflight: {len(list((gen / 'harness').glob('*.json')))} harnesses, {failed} machine errors")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
