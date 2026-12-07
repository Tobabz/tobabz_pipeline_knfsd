#!/usr/bin/env python3
import argparse
import importlib.util
import json
import pathlib
import shutil

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("_s3_order", HERE / "s3_order.py")
ORDER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ORDER)

EMBED_BUNDLE_LIMIT = 800_000


def rows(path):
    return [json.loads(x) for x in pathlib.Path(path).read_text(errors="replace").splitlines()
            if x.strip()]


def record(path, cid):
    return next(x for x in rows(path) if x.get("cand_id") == cid)


def load(path, default=None):
    try:
        return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        return {} if default is None else default


def _prompt(card, harness, bundle, immutable_trigger, bundle_file=None):
    lead = (
        "Decide retry or discard from only the immutable card, built harness, and machine bundle. "
        "Copy this immutable trigger_point exactly: "
        + json.dumps(immutable_trigger, ensure_ascii=False) + ". Exact source lines available for citation are in "
        "bundle.trigger_source, bundle.mismatch_source, and the cited first_failed_gate; "
        "measured facts use dotted paths into the bundle and value_json contains the exact JSON-encoded value. "
        "If bundle.first_failed_gate has a number, retry.gate must equal that number.\n\n"
        "## Immutable S1 card\n```json\n" + json.dumps(card, ensure_ascii=False, indent=1) +
        "\n```\n\n## Current harness\n```json\n" + json.dumps(harness, ensure_ascii=False, indent=1) + "\n```\n\n"
    )
    if bundle_file:
        return lead + (
            "## Failed reach bundle file\n"
            f"Read `{bundle_file}` in the current working directory. It is the complete machine bundle used for validation. "
            "Read only this file and do not print it in full; use jq/grep to inspect only the keys needed for the decision. "
            "The decision keys are `first_failed_gate`, `trigger_source`, `mismatch_source`, `mismatch`, "
            "`trace_excerpt`, `deepest_gcov`, `server`, `path_gates`, `measurement.orders`, "
            "`measurement.trigger_line`, and `previous_mismatches`.\n"
        )
    return lead + "## Failed reach bundle\n```json\n" + json.dumps(
        bundle, ensure_ascii=False, indent=1) + "\n```\n"


def _install_bundle(bundle_path, call_work):
    work = pathlib.Path(call_work)
    work.mkdir(parents=True, exist_ok=True)
    target = work / "bundle.json"
    shutil.copyfile(bundle_path, target)
    return target.name


def prepare(a):
    rec = record(a.for_s2, a.cid)
    card = rec.get("card") or {}
    immutable_trigger = dict(card.get("trigger_point") or {})
    immutable_trigger["function"] = (card.get("location") or {}).get("function")
    harness = load(pathlib.Path(a.gen) / "harness" / f"{a.cid}.json")
    reach = load(pathlib.Path(a.out) / "reach" / f"{a.cid}.json")
    run = load(pathlib.Path(a.out) / "run" / f"{a.cid}.json")
    gcov = load(pathlib.Path(a.out) / "gcov" / f"{a.cid}.json")
    seed = load(pathlib.Path(a.gen) / "seeds" / a.cid / "0001.json")
    previous = []
    for p in sorted((pathlib.Path(a.out) / "attempts" / a.cid).glob("*/*/reach.json")):
        r = load(p)
        bad = next((x for x in (r.get("orders") or {}).values()
                    if not x.get("passed")), {})
        previous.append({"attempt": p.parent.name, "last_seen": bad.get("last_seen"),
                         "first_missing": bad.get("first_missing")})
    bundle = ORDER.make_bundle(card, harness, reach, run, gcov, a.source, previous,
                               seed=seed)
    bpath = pathlib.Path(a.bundle)
    bpath.parent.mkdir(parents=True, exist_ok=True)
    bpath.write_text(json.dumps(bundle, ensure_ascii=False, indent=1) + "\n")
    prompt = pathlib.Path(a.prompt)
    prompt.parent.mkdir(parents=True, exist_ok=True)
    text = _prompt(card, harness, bundle, immutable_trigger)
    if len(text) > EMBED_BUNDLE_LIMIT:
        if not a.call_work:
            raise ValueError("a large judge bundle needs --call-work")
        text = _prompt(card, harness, bundle, immutable_trigger,
                       _install_bundle(bpath, a.call_work))
    prompt.write_text(text, encoding="utf-8")


def validate(a):
    rec = record(a.for_s2, a.cid)
    card = rec.get("card") or {}
    answer, bundle = load(a.answer), load(a.bundle)
    result = ORDER.validate_decision(answer, card, bundle, a.source)
    result["answer"] = answer
    p = pathlib.Path(a.result)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n")
    return 0 if result.get("effective_action") in ("retry", "discard") else 1


def reask(a):
    prompt = pathlib.Path(a.original_prompt).read_text(encoding="utf-8")
    check, answer = load(a.check), load(a.answer)
    if "## Failed reach bundle file" in prompt:
        if not a.call_work or not a.bundle:
            raise ValueError("a file-backed judge reask needs --bundle and --call-work")
        _install_bundle(a.bundle, a.call_work)
    pathlib.Path(a.prompt).write_text(
        prompt + "\n\n## Your previous answer was machine-invalid\n"
        "Fix only these validation errors and return the complete decision JSON again. "
        "Do not change a fact to make it fit; cite its exact value_json.\n```json\n"
        + json.dumps({"errors": check.get("errors") or [], "answer": answer},
                     ensure_ascii=False, indent=1) + "\n```\n",
        encoding="utf-8")


def fallback(a):
    rec = record(a.for_s2, a.cid)
    card, bundle = rec.get("card") or {}, load(a.bundle)
    server, failed = bundle.get("server") or {}, bundle.get("first_failed_gate") or {}
    if server.get("run") not in (None, "", "ok") and not server.get("steps"):
        retry = {"kind": "harness_build", "gate": None,
                 "field": "@harness.serialization",
                 "value": "repair the malformed field named by server.why"}
        instruction = ("The judge output stayed invalid. Regenerate the harness from the machine bundle: "
                       + str(server.get("why") or "serialization/build failed before send"))
    else:
        retry = {"kind": "gate", "gate": failed.get("number"),
                 "field": failed.get("sent_field") or
                          (failed.get("controlled_by") or {}).get("field") or "request field",
                 "value": str(failed.get("pass_requires") or "a value that passes this gate")}
        instruction = ("The judge output stayed invalid. Use the machine first-failed-gate bundle "
                       "as ordinary S2 retry feedback; do not change the trigger point.")
    trigger = dict(card.get("trigger_point") or {})
    trigger["function"] = (card.get("location") or {}).get("function")
    answer = {"action": "retry", "instruction": instruction, "retry": retry,
              "trigger_point": trigger,
              "expected_order": {"change": False, "path": [], "path_a": [], "path_b": []},
              "evidence": {"source": [], "facts": []}}
    result = {"valid": True, "errors": [], "requested_action": "retry",
              "effective_action": "retry", "instruction": instruction,
              "machine_fallback": True, "answer": answer}
    pathlib.Path(a.result).write_text(
        json.dumps(result, ensure_ascii=False, indent=1) + "\n")


def _semantic_value(value):
    if isinstance(value, str):
        text = value.strip()
        low = text.lower()
        if low in ("true", "false"):
            return low == "true"
        try:
            return json.loads(text)
        except ValueError:
            return " ".join(text.split())
    if isinstance(value, list):
        return [_semantic_value(x) for x in value]
    if isinstance(value, dict):
        return {k: _semantic_value(v) for k, v in sorted(value.items())}
    return value


def _named_controller(field):
    text = str(field or "").strip().lower()
    return bool(text and text not in ("request field", "field", "value")
                and not text.startswith("@harness.serialization"))


def controller_check(a):
    decision, bundle = load(a.decision), load(a.bundle)
    answer = decision.get("answer") or {}
    retry = answer.get("retry") or {}
    harness = load(a.harness)
    build = load(a.build)
    before = ((bundle.get("first_failed_gate") or {}).get("controlled_value") or {}).get("sent")
    same_requested = (_named_controller(retry.get("field")) and
                      _semantic_value(retry.get("value")) == _semantic_value(before))
    generic = not _named_controller(retry.get("field"))
    out = {"changed": False, "kind": retry.get("kind"),
           "gate": retry.get("gate"), "field": retry.get("field")}
    if not harness:
        if retry.get("kind") == "gate" and (same_requested or generic):
            out.update(changed=True, general_regeneration=True,
                       static_rejection=True,
                       reason=("the judge kept the controller value; the static refusal "
                               "is ordinary regeneration feedback"))
            rc = 0
        else:
            out.update(reason=str(build.get("why") or "the regenerated harness was statically rejected"),
                       static_rejection=True)
            rc = 10
    elif retry.get("kind") != "gate":
        out.update(changed=True, reason="the pre-send harness failure was repaired")
        rc = 0
    else:
        gate = retry.get("gate")
        binding = next((x for x in harness.get("path_gate_bindings") or []
                        if x.get("gate") == gate), {})
        after = binding.get("value")
        out.update(before=before, after=after, binding=binding)
        if binding.get("status") == "harness language missing":
            out.update(reason=str(binding.get("missing") or "controller is outside the harness language"),
                       harness_language_missing=True)
            rc = 11
        elif same_requested or generic:
            out.update(changed=True, general_regeneration=True,
                       reason=("the judge deliberately kept the controller value and "
                               "asked for another request change"))
            rc = 0
        elif _semantic_value(before) == _semantic_value(after):
            out["reason"] = f"the named controller field {retry.get('field')} did not change"
            rc = 10
        else:
            out.update(changed=True, reason="the named controller field changed")
            rc = 0
    pathlib.Path(a.result).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.result).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name in ("prepare", "validate", "fallback"):
        p = sp.add_parser(name)
        p.add_argument("cid"); p.add_argument("--for-s2", required=True)
        p.add_argument("--gen", required=True); p.add_argument("--out", required=True)
        p.add_argument("--source", required=True); p.add_argument("--bundle", required=True)
        if name == "prepare":
            p.add_argument("--prompt", required=True)
            p.add_argument("--call-work", default="")
        elif name == "validate":
            p.add_argument("--answer", required=True); p.add_argument("--result", required=True)
        else:
            p.add_argument("--result", required=True)
    p = sp.add_parser("reask")
    p.add_argument("--original-prompt", required=True); p.add_argument("--answer", required=True)
    p.add_argument("--check", required=True); p.add_argument("--prompt", required=True)
    p.add_argument("--bundle", default=""); p.add_argument("--call-work", default="")
    p = sp.add_parser("controller-check")
    p.add_argument("--bundle", required=True); p.add_argument("--decision", required=True)
    p.add_argument("--harness", required=True); p.add_argument("--build", required=True)
    p.add_argument("--result", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        prepare(a)
        return 0
    if a.cmd == "reask":
        reask(a)
        return 0
    if a.cmd == "fallback":
        fallback(a)
        return 0
    if a.cmd == "controller-check":
        return controller_check(a)
    return validate(a)


if __name__ == "__main__":
    raise SystemExit(main())
