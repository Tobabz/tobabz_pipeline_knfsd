#!/usr/bin/env python3
"""S1 output checks - only what a machine can decide.




**Whether something is a vulnerability is not decided here.** Downstream does that. What is looked at
here is whether the quote is really there, whether the range is in scope, and whether the facts match S0 s measurement - bytes and numbers only.

Usage:
  verify.py triage  DIR          stage-1 output
  verify.py hunt    DIR          stage-2 output
  verify.py bundles bundles.jsonl
  verify.py pool    DIR...       whether the run may go into the pool (the provenance check)
"""
import argparse
import collections
import hashlib
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cite
import candidate_card
import provenance

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent
PREP = S1.parent / "0_Pipeline_Preparation"
SRC = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")

_T = {}


lines = cite.lines


sys.path.insert(0, str(PREP / "bin"))
import scopelib


def in_scope(rel):
    return scopelib.ok(PREP, rel)


strip_prefix = cite.strip_prefix


def outputs(d):
    return [p for p in sorted(pathlib.Path(d).glob("*.json")) if p.name != "run.json"]


class Report:

    def __init__(self):
        self.fail = collections.Counter()
        self.detail = collections.defaultdict(list)
        self.block = set()
        self.n = 0
        self.src = None

    def seen(self, files):
        files = list(files)
        self.src = len(files)
        return files

    def bad(self, check, where, msg, blocking=False):
        self.fail[check] += 1
        self.detail[check].append(f"{where}: {msg}")
        if blocking:
            self.block.add(check)

    EMPTY_OK = ("document numbers",)

    def done(self, title):
        print(f"\n{title} - {self.n} checked"
              + (f" (input files {self.src})" if self.src is not None else ""))
        empty = self.src == 0 if self.src is not None else self.n == 0
        if empty and not any(title.startswith(x) for x in self.EMPTY_OK):
            print("  [failed] there are 0 inputs - having no input is not recorded as a "
                  "pass. Check the directory")
            return 1
        if self.src is not None and self.n == 0:
            print("  (0 findings - this lens claimed nothing. "
                  "**That is a normal result**: a refutation is an outcome too)")
        if not self.fail:
            print("  passed. Nothing dropped out")
            return 0
        for c, k in self.fail.most_common():
            tag = "blocking" if c in self.block else "reported"
            print(f"  [{k}] {c}  ({tag})")
            for d in self.detail[c][:6]:
                print(f"        {d}")
            if k > 6:
                print(f"        ... and {k-6} more")
        if self.block:
            print(f"  -> {len(self.block)} blocking kinds. These are problems downstream does not catch")
            return 1
        print("  -> all reported items. Downstream catches these")
        return 0


OUTSIDE = collections.Counter()


def check_quote(rep, where, ev):
    rel = ev.get("file")
    if rel and not in_scope(rel):
        OUTSIDE[rel] += 1
    kind, why = cite.check_one(ev)
    if kind:
        rep.bad(KIND_KO.get(kind, kind), where, why)
        return False
    return True


KIND_KO = {
    "hallucinated": "hallucinated quote (not what is on that line)",
    "line_off": "the quoted line number is off",
    "whitespace": "the quoted whitespace does not match",
    "joined": "several lines quoted joined into one",
    "missing_file": "quoted a file that does not exist",
    "out_of_range": "quoted a line past the end of the file",
    "missing_field": "a quote field is missing",
}


def cmd_triage(args):
    rep = Report()
    for f in rep.seen(outputs(args.dir)):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError as e:
            rep.bad("not JSON", f.name, str(e))
            continue
        rel = d.get("file")
        L = lines(rel) if rel else None
        if L is None:
            rep.bad("no such file", f.name, str(rel))
            continue
        for i, b in enumerate(d.get("bundles") or []):
            rep.n += 1
            w = f"{f.name}#{i}"
            a = b.get("anchor") or {}
            if not (a.get("line") and 1 <= a["line"] <= len(lines(a.get("file") or rel) or [])):
                rep.bad("the anchor is outside the file", w, str(a))
            rs = b.get("ranges") or []
            if not rs:
                rep.bad("no range", w, "")
            span = 0
            for r in rs:
                rr, ln = r.get("file") or rel, r.get("line") or [0, 0]
                RL = lines(rr)
                if RL is None:
                    rep.bad("a file with no range", w, str(rr))
                    continue
                if not in_scope(rr):
                    rep.bad("a file out of scope", w, rr)
                if not (1 <= ln[0] <= ln[1] <= len(RL)):
                    rep.bad("the range is outside the file", w, f"{rr}:{ln} ({len(RL)} lines in all)")
                elif rr == rel:
                    span += ln[1] - ln[0] + 1
            if span >= len(L) * 0.9 and len(L) > 200:
                rep.bad("gave the whole file as a bundle", w, f"{span}/{len(L)} lines")
            if not b.get("hypothesis"):
                rep.bad("the hypothesis is empty", w, "")
    covered = set()
    for f in outputs(args.dir):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError:
            continue
        rel = d.get("file")
        for b2 in d.get("bundles") or []:
            for r in b2.get("ranges") or []:
                rr, ln = r.get("file") or rel, r.get("line") or [0, 0]
                covered.add((rr, ln[0], ln[1]))
    files = {f for f, _a, _b in covered}
    want = {}
    mp = PREP / "surface.jsonl"
    if files and mp.is_file():
        for line in open(mp):
            row = json.loads(line)
            if row.get("file") not in files:
                continue
            if row.get("gate") != "G0" and not row.get("bypass"):
                continue
            ln = row.get("line") or []
            want[(row["file"], row["fn"])] = (ln[0] if isinstance(ln, list) and ln
                                              else None)
    missed = [f"{fl}:{fn}" for (fl, fn), lo in want.items()
              if lo is None or not any(fl == cf and a2 <= lo <= b2
                                       for cf, a2, b2 in covered)]
    rep.n += 1
    if missed:
        rep.bad("a G0 or bypass function triage.md asked for is not in the bundle",
                f"{len(missed)} of {len(want)} missing",
                ", ".join(sorted(missed)[:6]))
    else:
        print(f"  all {len(want)} G0 and bypass functions of the selected files are in a bundle")
    return rep.done("stage 1 (triage)")


NULL_EXPECT = {
    "memory": ("decode_site", "attacker_input"),
}


def cmd_hunt(args):
    rep = Report()
    oracle_kinds = collections.Counter()
    nulls = collections.Counter()
    seen_cls = collections.Counter()
    how = collections.Counter()
    san = collections.Counter()
    local_steps = []
    precond_empty = 0
    for f in rep.seen(outputs(args.dir)):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError as e:
            rep.bad("not JSON", f.name, str(e), blocking=True)
            continue
        for i, fi in enumerate(d.get("findings") or []):
            rep.n += 1
            w = f"{f.name}#{i}"
            ev = fi.get("evidence") or []
            if not ev:
                rep.bad("0 pieces of evidence (downstream check_cite drops it)", w, "")
            for e in ev:
                check_quote(rep, w, e)
            loc = fi.get("location") or {}
            if loc.get("file") and lines(loc["file"]) is None:
                rep.bad("a file that does not exist as the location", w, loc["file"], blocking=True)
            cls = fi.get("class")
            seen_cls[cls] += 1
            for fld in ("decode_site", "attacker_input", "target_value", "missing_check"):
                if not fi.get(fld):
                    nulls[(cls, fld)] += 1
                    if fld in NULL_EXPECT.get(cls, ()):
                        rep.bad(f"it is {cls} yet `{fld}` is empty", w, "")
            trig = fi.get("trigger") or []
            if not trig:
                rep.bad("`trigger` is empty (there is nothing to say what to send)", w, "")
            for t in trig:
                how[t.get("how")] += 1
                if t.get("how") == "local":
                    local_steps.append((w, (t.get("what") or "")[:50]))
            if not (fi.get("preconditions") or []):
                precond_empty += 1
            for o in fi.get("oracle") or []:
                oracle_kinds[o.get("kind")] += 1
                m = (o.get("match") or "").strip()
                if o.get("kind") == "sanitizer" and " in " not in m and "::" not in m:
                    rep.bad("no function name in the sanitizer oracle", w, m[:60])
                if o.get("kind") == "sanitizer":
                    san[(m.split(":", 1)[0].strip().upper() if ":" in m[:12]
                         else "(none)")] += 1
                if not m:
                    rep.bad("the oracle pattern is empty", w, str(o.get("kind")))
        for i, r in enumerate(d.get("refuted") or []):
            for e in r.get("evidence") or []:
                check_quote(rep, f"{f.name}!refuted#{i}", e)
    rc = rep.done("stage 2 (hunter)")
    if how:
        print(f"  {sum(how.values())} trigger steps: {dict(how)}"
              + (f" · {precond_empty} findings with an empty precondition" if precond_empty else ""))
        for w, what in local_steps[:6]:
            print(f"        a local step  {w}: {what}  <- was a remote equivalent caller looked for")
    if san:
        print(f"  sanitizer prefixes (they pick the kernel - KASAN and KCSAN are built separately): "
              f"{dict(san)}")
    if oracle_kinds:
        print(f"  oracle kinds: {dict(oracle_kinds)}")
    if seen_cls:
        print("  the share of empty fields (the side effect of allowing `null` - a star is a field that class is expected to fill):")
        flds = (("decode_site", "decode"), ("attacker_input", "attacker"),
                ("target_value", "target"), ("missing_check", "missing"))
        print(f"        {'class':12s} {'n':>3s}  " +
              "  ".join(f"{s:>12s}" for _, s in flds))
        for cls, n in seen_cls.most_common():
            cells = []
            for f, _ in flds:
                k = nulls[(cls, f)]
                mark = "✱" if f in NULL_EXPECT.get(cls, ()) else " "
                cells.append(f"{mark}{k:2d}/{n:<2d} {100*k//n:3d}%")
            print(f"        {str(cls):12s} {n:3d}  " + "  ".join(cells))
    if OUTSIDE:
        print(f"  {sum(OUTSIDE.values())} out-of-scope quotes (not a drop - they came from a lookup tool):")
        for rel, k in OUTSIDE.most_common(8):
            print(f"        {k:3d}  {rel}")
    return rc


def cmd_hunt_cards(args):
    rep = Report()
    classes, kinds = collections.Counter(), collections.Counter()
    for f in rep.seen(outputs(args.dir)):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError as e:
            rep.bad("not JSON", f.name, str(e), blocking=True)
            continue
        for i, card in enumerate(d.get("findings") or []):
            rep.n += 1
            where = f"{f.name}#{i}"
            loc, tp = card.get("location") or {}, card.get("trigger_point") or {}
            classes[loc.get("class")] += 1
            check_quote(rep, where + ".trigger_point", tp)
            for no, gate in enumerate(card.get("path_gates") or [], 1):
                check_quote(rep, f"{where}.path_gates[{no}]", gate)
            for ev in card.get("evidence") or []:
                check_quote(rep, where, ev)
            if not card.get("evidence"):
                rep.bad("0 pieces of evidence", where, "the card cannot be checked")
            for why in candidate_card.validate(card):
                rep.bad(why.split("]", 1)[0].lstrip("[") or "candidate card", where, why)
            obs = card.get("expected_observation") or {}
            kinds[obs.get("kind")] += 1
            if not str(obs.get("match") or "").strip():
                rep.bad("the expected observation is empty", where, "")
            if loc.get("class") == "concurrency" and not card.get("concurrency"):
                rep.bad("a concurrency card has no two-path description", where, "")
            if loc.get("class") == "concurrency" and not str(card.get("race_consequence") or "").strip():
                rep.bad("a concurrency card has no damaging race consequence", where, "")
            if loc.get("class") != "concurrency" and card.get("concurrency") is not None:
                rep.bad("a non-concurrency card has a concurrency block", where, "")
        for i, row in enumerate(d.get("refuted") or []):
            for ev in row.get("evidence") or []:
                check_quote(rep, f"{f.name}!refuted#{i}", ev)
    rc = rep.done("stage 2 (candidate cards)")
    if classes:
        print(f"  classes: {dict(classes)}")
    if kinds:
        print(f"  expected observations: {dict(kinds)}")
    return rc


def cmd_reuse(args):
    d = pathlib.Path(args.dir)
    p = d / "reuse.jsonl"
    if not p.is_file():
        print("there is no reuse.jsonl - there was no reuse (pass)")
        return 0
    rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip()]
    bad = []
    for r in rows:
        if r.get("sha256_old") != r.get("sha256_new"):
            bad.append(f"{r.get('out')}: the old and new hashes differ "
                       f"({r.get('sha256_old')} ≠ {r.get('sha256_new')})")
            continue
        used = r.get("template_used") or {}
        current = r.get("template_current") or {}
        if (not used.get("agents_hash")
                or used.get("agents_hash") != current.get("agents_hash")):
            bad.append(f"{r.get('out')}: the assembled AGENTS.md hashes differ or are missing "
                       f"({used.get('agents_hash')} ≠ {current.get('agents_hash')})")
            continue
        if not (d / str(r.get("out"))).is_file():
            bad.append(f"{r.get('out')}: it is written down but the copied output is not there")
        if not r.get("old_builder"):
            bad.append(f"{r.get('out')}: the old builder was not written down")
        if r.get("prompts_dir"):
            q = pathlib.Path(r["prompts_dir"]) / str(r.get("prompt") or "")
            if not q.is_file():
                bad.append(f"{r.get('out')}: that input {q} is not there now")
            else:
                if r.get("normalized") == "bundle-id":
                    _t = re.sub(r"\bb\d{5}\b", "bNNNNN",
                                q.read_text(encoding="utf-8"))
                    _now = "sha256:" + hashlib.sha256(_t.encode()).hexdigest()
                else:
                    _now = "sha256:" + hashlib.sha256(q.read_bytes()).hexdigest()
                if _now != r.get("sha256_new"):
                    bad.append(f"{r.get('out')}: the hash of the current input differs "
                               f"({_now} ≠ {r.get('sha256_new')})")
    print(f"reuse {len(rows)} rows · mismatched {len(bad)}")
    for b in bad[:20]:
        print("  !!", b)
    return 1 if bad else 0


def cmd_bundles(args):
    rep = Report()
    seen = set()
    for l in pathlib.Path(args.path).open():
        if not l.strip():
            continue
        b = json.loads(l)
        rep.n += 1
        if b["bundle_id"] in seen:
            rep.bad("duplicate bundle_id", b["bundle_id"], "")
        seen.add(b["bundle_id"])
        for r in b["ranges"]:
            L = lines(r["file"])
            if L is None:
                rep.bad("no such file", b["bundle_id"], r["file"])
            elif not (1 <= r["line"][0] <= r["line"][1] <= len(L)):
                rep.bad("the range is outside the file", b["bundle_id"], f"{r['file']}:{r['line']}")
        if b["lines"] <= 0:
            rep.bad("0 lines", b["bundle_id"], "")
    return rep.done("bundles")


def cmd_pool(args):
    bad = 0
    for d in args.dirs:
        ok, why = provenance.admit(d)
        print(f"  {'allowed' if ok else 'refused'}  {d}")
        print(f"          {why}")
        bad += not ok
    _q = pathlib.Path(getattr(args, "pool", "") or ".") / "export/for_s2.jsonl"
    if getattr(args, "pool", "") and _q.is_file():
        seen, dups = {}, []
        for ln in _q.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            r = json.loads(ln)
            k = r.get("dedup_key")
            if k in seen:
                dups.append((k, seen[k], r.get("cand_id")))
            else:
                seen[k] = r.get("cand_id")
        print(f"  queue {len(seen) + len(dups)} rows · {len(dups)} pairs with the same dedup_key")
        for k, a, b in dups[:10]:
            print(f"    !! {a} · {b} — dedup_key {str(k)[:16]}")
        if dups:
            print("     that would build a harness for the same defect twice and spend the S3 and S4 budget twice "
                  "- the ingest should have folded it")
            bad += 1
    print(f"\n{len(args.dirs)-bad} of {len(args.dirs)} allowed, {bad} refused")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    s = ap.add_subparsers(dest="cmd", required=True)
    p = s.add_parser("pool")
    p.add_argument("dirs", nargs="+")
    p.add_argument("--pool", default="",
                   help="the pool directory - given it, duplicate dedup_keys in for_s2 are blocked too")
    p = s.add_parser("triage")
    p.add_argument("dir")
    p = s.add_parser("hunt")
    p.add_argument("dir")
    p = s.add_parser("reuse")
    p.add_argument("dir")
    p = s.add_parser("bundles")
    p.add_argument("path")
    a = ap.parse_args()
    sys.exit(
        {
            "triage": cmd_triage,
            "reuse": cmd_reuse,
            "hunt": cmd_hunt_cards,
            "bundles": cmd_bundles,
            "pool": cmd_pool,
        }[a.cmd](a)
    )


if __name__ == "__main__":
    main()
