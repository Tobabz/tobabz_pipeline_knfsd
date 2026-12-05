#!/usr/bin/env python3
# -*- coding: utf-8 -*-
""" - it gathers **the signatures the lab produces** per image into one file.





The file: `<round>/4_fuzz/lab_signatures.json`

    {"sha256:<image>": {"<head line>": ["<pair>", ...]}, ...}

The image is that pair's `_stamp.fixture_reset` - without one, `none:no-frozen-image`
(an old disk). **A different image is a different lab**: the baseline of one image does not shake
the verdict of another.

    lab_sigs.py build <round>              # sweeps every baseline classification file and writes it again
    lab_sigs.py add <round> <image> <pair> <classification file>   # adds one pair's baseline
    lab_sigs.py has <round> <image> <head line>          # 0 = the lab produces it too
"""
import contextlib
import fcntl
import json
import os
import pathlib
import sys
import tempfile

KEYS = ("reports", "target_reports", "in_scope_reports", "out_of_scope_reports",
        "background_reports")


def heads(d):
    out = set()
    for k in KEYS:
        for r in (d.get(k) or []):
            if r.get("head"):
                out.add(str(r["head"])[:110])
    return out


def path(rd):
    root = pathlib.Path(rd).resolve()
    if not (root / "round.json").is_file():
        raise ValueError(f"{root} is not a round directory (round.json is missing)")
    return root / "4_fuzz/lab_signatures.json"


@contextlib.contextmanager
def locked(rd, exclusive=True):
    p = path(rd)
    p.parent.mkdir(parents=True, exist_ok=True)
    with (p.parent / (p.name + ".lock")).open("a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield p
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _load(p):
    if not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return {}
    return {k: v for k, v in d.items() if not str(k).startswith("_")}


def load(rd):
    with locked(rd, exclusive=False) as p:
        return _load(p)


def _save(p, d):
    d = {k: v for k, v in d.items() if not str(k).startswith("_")}
    d["_why"] = ("**the signatures the lab produces**. These are head lines that fired in any pair's "
                 "baseline of the same image (its own included) - that report may not have been woken "
                 "by our traffic. It is told per image (`fixture_reset`): "
                 "a different image is a different lab. The S4 verdict, the confirming run and "
                 "the ledger all look at **this one file**.")
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=p.parent,
                prefix=p.name + ".", suffix=".tmp", delete=False) as f:
            tmp = pathlib.Path(f.name)
            f.write(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()


def save(rd, d):
    with locked(rd) as p:
        _save(p, d)


def image_of(rd, pair):
    p = pathlib.Path(rd) / "4_fuzz/fuzz" / f"{pair}.json"
    if p.is_file():
        try:
            st = (json.loads(p.read_text()).get("_stamp") or {})
            if st.get("fixture_reset"):
                return str(st["fixture_reset"])
        except ValueError:
            pass
    return "none:no-frozen-image"


def cmd_build(rd):
    dm = pathlib.Path(rd) / "4_fuzz/fuzz/dmesg"
    out = {}
    n = 0
    _cd = pathlib.Path(rd) / "4_fuzz/confirm/fuzz/dmesg"
    for p in (sorted(dm.glob("*.baseline.class.json"))
              + sorted(_cd.glob("*.baseline*.class.json"))):
        pair = p.name.split(".baseline")[0]
        try:
            d = json.loads(p.read_text())
        except ValueError:
            continue
        img = image_of(rd, pair)
        n += 1
        for h in heads(d):
            out.setdefault(img, {}).setdefault(h, [])
            if pair not in out[img][h]:
                out[img][h].append(pair)
    save(rd, out)
    for img, sigs in sorted(out.items()):
        if str(img).startswith("_"):
            continue
        print(f"  {img[:28]} - signatures {len(sigs)} "
              f"(baselines {len({x for v in sigs.values() for x in v})} pairs)")
    print(f"{n} baseline classification files -> {path(rd)}")
    return 0


def cmd_add(rd, img, pair, clsfile):
    try:
        c = json.loads(pathlib.Path(clsfile).read_text())
    except (OSError, ValueError):
        print("  could not read the classification file - nothing was added")
        return 1
    k = 0
    with locked(rd) as p:
        d = _load(p)
        for h in heads(c):
            d.setdefault(img, {}).setdefault(h, [])
            if pair not in d[img][h]:
                d[img][h].append(pair)
                k += 1
        _save(p, d)
    print(f"  added the baseline of {pair} to the lab signatures (new places {k}, "
          f"image {img[:24]})")
    return 0


def cmd_has(rd, img, head):
    with locked(rd, exclusive=False) as p:
        sigs = (_load(p).get(img) or {})
    return 0 if str(head)[:110] in sigs else 1


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd, rd = argv[1], argv[2]
    if cmd == "build":
        return cmd_build(rd)
    if cmd == "add":
        return cmd_add(rd, argv[3], argv[4], argv[5])
    if cmd == "has":
        return cmd_has(rd, argv[3], argv[4])
    print(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
