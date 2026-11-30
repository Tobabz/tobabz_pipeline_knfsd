#!/usr/bin/env python3
"""Freeze and assemble the per-round triage template."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import sys

S1 = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_AGENTS = S1 / "agents/triage/AGENTS.md"
DEFAULT_PROMPT = S1 / "prompts/triage.md"
DEFAULT_SLOTS = S1 / "agents/triage/slots.json"
DEFAULT_FOCUS = S1 / "prompts/triage.focus.json"
SLOTS = ("relations", "example", "pitfalls")
TOKENS = {name: "{{slot_" + name + "}}" for name in (*SLOTS, "focus")}
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def _json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def _canonical(data):
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _write(path, text):
    path = pathlib.Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _replace_one(text, token, value, source):
    if text.count(token) != 1:
        raise ValueError(f"{source}: expected one {token}, found {text.count(token)}")
    return text.replace(token, value)


def _boundary(text, name, source):
    begin = f"<!-- TRIAGE_SLOT_BEGIN id={name} -->"
    end = f"<!-- TRIAGE_SLOT_END id={name} -->"
    token = TOKENS[name]
    if text.count(begin) != 1 or text.count(end) != 1 or text.count(token) != 1:
        raise ValueError(f"{source}: the {name} slot boundary is missing or duplicated")
    if not text.index(begin) < text.index(token) < text.index(end):
        raise ValueError(f"{source}: the {name} token is outside its slot boundary")


def _validated(agents, prompt, slots, focus):
    version = slots.get("template_version")
    if not isinstance(version, str) or not ID.fullmatch(version):
        raise ValueError("slots.json: template_version is missing or invalid")
    if focus.get("template_version") != version:
        raise ValueError("slots.json and focus.json have different template_version values")
    ids = set()
    for name in SLOTS:
        row = slots.get(name) or {}
        sid, body = row.get("id"), row.get("text")
        if not isinstance(sid, str) or not ID.fullmatch(sid):
            raise ValueError(f"slots.json: {name}.id is missing or invalid")
        if sid in ids:
            raise ValueError(f"slots.json: duplicate id {sid}")
        if not isinstance(body, str):
            raise ValueError(f"slots.json: {name}.text must be a string")
        ids.add(sid)
        _boundary(agents, name, "AGENTS.md")
        _replace_one(agents, TOKENS[name], body, "AGENTS.md")
    focus_id = focus.get("id")
    if not isinstance(focus_id, str) or not ID.fullmatch(focus_id) or focus_id in ids:
        raise ValueError("focus.json: id is missing, invalid or duplicated")
    ids.add(focus_id)
    _boundary(prompt, "focus", "triage.md")
    _replace_one(prompt, TOKENS["focus"], "", "triage.md")
    for row in focus.get("fragments") or []:
        fid, rel, body = row.get("id"), row.get("file"), row.get("text")
        if not isinstance(fid, str) or not ID.fullmatch(fid):
            raise ValueError("focus.json: every fragment needs a valid id")
        if fid in ids:
            raise ValueError(f"focus.json: duplicate id {fid}")
        if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in pathlib.PurePosixPath(rel).parts:
            raise ValueError(f"focus.json: {fid} has an invalid file")
        if not isinstance(body, str) or not body.strip():
            raise ValueError(f"focus.json: {fid}.text is empty")
        ids.add(fid)
    return version


def _hash(parts):
    h = hashlib.sha256()
    for name, body in parts:
        h.update(name.encode())
        h.update(b"\0")
        h.update(body.encode())
        h.update(b"\0")
    return "sha256:" + h.hexdigest()[:16]


def _text_hash(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _snapshot_parts(out):
    out = pathlib.Path(out)
    return [
        ("AGENTS.skeleton.md", (out / "AGENTS.skeleton.md").read_text(encoding="utf-8")),
        ("triage.skeleton.md", (out / "triage.skeleton.md").read_text(encoding="utf-8")),
        ("slots.json", (out / "slots.json").read_text(encoding="utf-8")),
        ("focus.json", (out / "focus.json").read_text(encoding="utf-8")),
    ]


def verify(out):
    out = pathlib.Path(out)
    manifest = _json(out / "manifest.json")
    parts = _snapshot_parts(out)
    agents, prompt = parts[0][1], parts[1][1]
    slots, focus = json.loads(parts[2][1]), json.loads(parts[3][1])
    version = _validated(agents, prompt, slots, focus)
    got = _hash(parts)
    skeleton = _hash(parts[:2])
    if manifest.get("template_version") != version:
        raise ValueError(f"{out}: template version differs from the manifest")
    if manifest.get("template_hash") != got or manifest.get("skeleton_hash") != skeleton:
        raise ValueError(f"{out}: template bytes differ from the manifest")
    assembled = agents
    for name in SLOTS:
        assembled = _replace_one(assembled, TOKENS[name], slots[name]["text"], "AGENTS.md")
    if (out / "AGENTS.md").read_text(encoding="utf-8") != assembled:
        raise ValueError(f"{out}: assembled AGENTS.md differs from its skeleton and slots")
    if manifest.get("agents_hash") != _text_hash(assembled):
        raise ValueError(f"{out}: assembled AGENTS.md hash differs from the manifest")
    return manifest


def prepare(out, agents=DEFAULT_AGENTS, prompt=DEFAULT_PROMPT,
            slots=DEFAULT_SLOTS, focus=DEFAULT_FOCUS):
    out = pathlib.Path(out)
    manifest = out / "manifest.json"
    if manifest.is_file():
        return verify(out)
    agents_text = pathlib.Path(agents).read_text(encoding="utf-8")
    prompt_text = pathlib.Path(prompt).read_text(encoding="utf-8")
    slot_data, focus_data = _json(slots), _json(focus)
    version = _validated(agents_text, prompt_text, slot_data, focus_data)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "AGENTS.skeleton.md": agents_text,
        "triage.skeleton.md": prompt_text,
        "slots.json": _canonical(slot_data),
        "focus.json": _canonical(focus_data),
    }
    assembled = agents_text
    for name in SLOTS:
        assembled = _replace_one(assembled, TOKENS[name], slot_data[name]["text"], "AGENTS.md")
    files["AGENTS.md"] = assembled
    for name, body in files.items():
        _write(out / name, body)
    parts = _snapshot_parts(out)
    fragments = focus_data.get("fragments") or []
    data = {
        "_why": "the exact locked skeleton, editable slots and file focus fragments used by this round",
        "template_version": version,
        "template_hash": _hash(parts),
        "skeleton_hash": _hash(parts[:2]),
        "agents_hash": _text_hash(assembled),
        "slot_ids": ({name: slot_data[name]["id"] for name in SLOTS}
                     | {"focus": focus_data["id"]}),
        "fragment_ids": [row["id"] for row in fragments],
    }
    _write(manifest, _canonical(data))
    return verify(out)


def prompt_for_file(out, rel):
    out = pathlib.Path(out)
    manifest = verify(out)
    prompt = (out / "triage.skeleton.md").read_text(encoding="utf-8")
    focus = _json(out / "focus.json")
    rows = [row for row in (focus.get("fragments") or []) if row["file"] == rel]
    body = "\n\n".join(
        f"<!-- TRIAGE_FRAGMENT_BEGIN id={row['id']} -->\n{row['text'].strip()}\n"
        f"<!-- TRIAGE_FRAGMENT_END id={row['id']} -->"
        for row in rows
    )
    return (_replace_one(prompt, TOKENS["focus"], body, "triage.md"),
            [row["id"] for row in rows], manifest)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("out")
    p.add_argument("--agents", default=str(DEFAULT_AGENTS))
    p.add_argument("--prompt", default=str(DEFAULT_PROMPT))
    p.add_argument("--slots", default=str(DEFAULT_SLOTS))
    p.add_argument("--focus", default=str(DEFAULT_FOCUS))
    p = sub.add_parser("verify")
    p.add_argument("out")
    a = ap.parse_args(argv)
    try:
        d = (prepare(a.out, a.agents, a.prompt, a.slots, a.focus)
             if a.cmd == "prepare" else verify(a.out))
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"!! triage template: {e}", file=sys.stderr)
        return 1
    print(f"template {d['template_version']}  {d['template_hash']}  skeleton {d['skeleton_hash']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
