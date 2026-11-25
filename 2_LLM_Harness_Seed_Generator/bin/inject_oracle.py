#!/usr/bin/env python3
"""**Fault injection (inject)** - set up with the kernel's own knobs. There is no new tool.






The specification (S2 gives it. The `oracle.inject` of `schemas/gen.json`):

    {target: <a function or a slab cache>, nth: <which call>, error: <the return value>,
     step: <the trigger step>}

  · For a function it is `fail_function` - **only a function in the `ALLOW_ERROR_INJECTION` list**
    works (the kernel makes it so: `FUNCTION_ERROR_INJECTION` builds that list and
    `/sys/kernel/debug/error_injection/list` shows it). The list is taken from the lab
    into `0_/evidence/error_inject.<kernel>.txt` - names are not written in prose.
  · For a slab cache it is `failslab`. `cache-filter` is turned on and only that cache's
    `/sys/kernel/slab/<name>/failslab` is set to 1 - a global slab failure shakes the whole
    server and makes that pair's result unreadable.
  · `nth` is **which call to fail**. It has to follow the kernel's subtraction exactly
    (`lib/fault-inject.c:should_fail_ex`: `if (space > size) { space -= size;
    return false; }`) - it skips **only when** `space` is greater than `size`. So
    fail_function has size=1 and thus `space = nth`, while failslab has size=object_size and thus
    `space = nth x object_size`, and with `times = 1` it fails once only.
    (With `space = nth-1`, fail_function fails one call earlier and failslab fails the first
    allocation regardless of nth.) So "during the trigger step only, times=1" is
    kept **by call count** (there is no need to line the step boundaries up with the runner - lining them up
    would mean splitting the runner, and that breaks the contract of one harness = one transcript).
  · **It is not set up on the control run.** The control of an inject is "the same input, with no injection".

It does not judge. `arm` prints the shell commands that set it up and `off` prints the ones that take it off -
what actually puts them in is `4_/bin/observe.sh` (the debugfs of the server guest).
"""
import argparse
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREP = pathlib.Path(os.environ.get("PREP", ROOT / "0_Pipeline_Preparation"))
NEED = ("target", "nth", "error", "step")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
FI = "/sys/kernel/debug/fail_function"
FS = "/sys/kernel/debug/failslab"


def specs_of(harness):
    return [o for o in (harness.get("oracle") or [])
            if (o.get("kind") or "") == "inject"]


def allow_list(kernel="kasan"):
    p = PREP / "evidence" / f"error_inject.{kernel}.txt"
    if not p.is_file():
        return []
    out = []
    for l in p.read_text().splitlines():
        l = l.strip()
        if not l or l.startswith("#"):
            continue
        out.append(l.split()[0])
    return out


def slab_meta(kernel="kasan"):
    p = PREP / "evidence" / f"slabcaches.{kernel}.txt"
    if not p.is_file():
        return {}
    out = {}
    for l in p.read_text().splitlines():
        l = l.strip()
        if not l or l.startswith("#"):
            continue
        f = l.split()
        out[f[0]] = {
            "object_size": int(f[1]) if len(f) > 1 and f[1].isdigit() else None,
            "aliases": int(f[2]) if len(f) > 2 and f[2].isdigit() else None,
        }
    return out


def slab_list(kernel="kasan"):
    return sorted(slab_meta(kernel))


def kind_of(target, kernel="kasan"):
    if target in allow_list(kernel):
        return "function"
    if target in slab_list(kernel):
        return "slab"
    return None


def check_spec(harness, kernel="kasan"):
    bad, nsteps = [], len(harness.get("steps") or [])
    for k, o in enumerate(specs_of(harness)):
        w = f"oracle[{k}](inject)"
        miss = [f for f in NEED if o.get(f) in (None, "")]
        if miss:
            bad.append(f"{w}: {miss} is missing")
            continue
        t = str(o["target"]).strip()
        if not NAME.match(t):
            bad.append(f"{w}: target {t!r} is not in the shape of a name")
            continue
        kd = kind_of(t, kernel)
        al, sl = allow_list(kernel), slab_list(kernel)
        if kd == "slab":
            m = slab_meta(kernel).get(t) or {}
            if not m.get("object_size"):
                bad.append(f"{w}: the object_size of the cache `{t}` is unknown - take "
                           f"`0_/evidence/slabcaches.{kernel}.txt` from the lab "
                           f"again (space = nth x object_size cannot be computed)")
            if m.get("aliases"):
                bad.append(f"{w}: the cache `{t}` is a **merged cache** "
                           f"(aliases={m['aliases']}) - the kernel refuses a write to that cache's "
                           f"failslab (`mm/slub.c:9410` "
                           f"`if (s->refcount > 1) return -EINVAL;`). Pick a cache that is not "
                           f"merged, or use function injection (fail_function)")
        if kd is None and (al or sl):
            near = [x for x in al if t.split("_")[0] in x][:6]
            bad.append(f"{w}: `{t}` **cannot be set up** - it is in neither the kernel's "
                       f"ALLOW_ERROR_INJECTION list"
                       f"(`0_/evidence/error_inject.{kernel}.txt`, {len(al)} entries) nor "
                       f"the slab cache list. Use a function from that list"
                       + (f" (close ones: {near})" if near else "")
                       + " or a slab cache name")
        if not isinstance(o["nth"], int) or o["nth"] < 1:
            bad.append(f"{w}: nth {o['nth']!r} is an integer of 1 or more "
                       f"(which call to fail)")
        if not isinstance(o["step"], int) or not (0 <= o["step"] < nsteps):
            bad.append(f"{w}: step {o['step']!r} is outside the steps range (0-{nsteps - 1})")
        if kd == "function":
            try:
                e = int(str(o["error"]), 0)
            except (TypeError, ValueError):
                bad.append(f"{w}: error {o['error']!r} cannot be read as an integer "
                           f"(the retval of fail_function is a number. For example -12 = -ENOMEM)")
            else:
                if e > 0:
                    bad.append(f"{w}: error {e} is greater than 0 - an error return value is "
                               f"negative or 0 (-12 = -ENOMEM · -5 = -EIO)")
        if not str(o.get("spec") or "").strip():
            bad.append(f"{w}: spec is missing - which recovery path does that failure break")
    return bad


def arm_cmds(spec, kernel="kasan"):
    t = str(spec.get("target")).strip()
    kd = kind_of(t, kernel)
    nth = int(spec.get("nth") or 1)
    if kd == "slab":
        os_ = (slab_meta(kernel).get(t) or {}).get("object_size")
        if not os_:
            return ([], f"the object_size of the cache `{t}` is unknown - take "
                        f"`0_/evidence/slabcaches.{kernel}.txt` again "
                        f"(0_/bin/lab_evidence.sh)")
        space = nth * int(os_)
        cmds = ["set -e",
                f"echo 1 > {FS}/cache-filter",
                f"echo 1 > /sys/kernel/slab/{t}/failslab",
                f"echo 100 > {FS}/probability",
                f"echo {space} > {FS}/space",
                f"echo 1 > {FS}/times",
                f"echo 1 > {FS}/verbose",
                f"echo N > {FS}/ignore-gfp-wait"]
        why = (f"failslab - fails allocation number {nth} of the cache `{t}` (object_size {os_}) "
               f"once: space = {nth}×{os_} = {space} · times=1 · "
               f"that cache only, with cache-filter")
    else:
        err = int(str(spec.get("error")), 0)
        space = nth
        cmds = ["set -e",
                f"echo {t} > {FI}/inject",
                f"echo 0x{err & 0xFFFFFFFFFFFFFFFF:x} > {FI}/{t}/retval",
                f"echo 100 > {FI}/probability",
                f"echo {space} > {FI}/space",
                f"echo 1 > {FI}/times",
                f"echo 1 > {FI}/verbose"]
        why = (f"fail_function - call number {nth} of `{t}` returns {err}: "
               f"space = {nth} (size=1) · times=1")
    return cmds, why


def fired_cmds():
    return ["echo \"ff_times=$(cat %s/times 2>/dev/null)\"" % FI,
            "echo \"fs_times=$(cat %s/times 2>/dev/null)\"" % FS,
            "echo \"dmesg_hits=$(dmesg | grep -c \'FAULT_INJECTION: forcing a "
            "failure\')\""]


def off_cmds():
    return [f"echo 0 > {FI}/times", f"echo 0 > {FI}/probability",
            f"echo > {FI}/inject",
            f"echo 0 > {FS}/times", f"echo 0 > {FS}/probability",
            f"echo 0 > {FS}/cache-filter"]


def point(spec, kernel="kasan"):
    t = str(spec.get("target")).strip()
    return {"target": t, "how": kind_of(t, kernel) or "unknown",
            "nth": spec.get("nth"), "error": spec.get("error"),
            "step": spec.get("step"), "spec": spec.get("spec"),
            "times": 1,
            "_why": "this pair was shaken with a fault injection set up - if a report comes out it is "
                    "counted separately as **'needs fault injection'** (not on the same line as a defect "
                    "that reproduces with no injection). It was not set up on the control run"}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", default=os.environ.get("KERNEL", "kasan"))
    ap.add_argument("--has", metavar="HARNESS", help="whether there is an inject oracle (0 yes)")
    ap.add_argument("--check", metavar="HARNESS", help="check the specification (0 pass · 1 refused)")
    ap.add_argument("--arm", metavar="HARNESS", help="print the commands that set it up")
    ap.add_argument("--off", action="store_true", help="print the commands that take it off")
    ap.add_argument("--fired", action="store_true",
                    help="print the commands that show whether it is set up (times, dmesg)")
    ap.add_argument("--point", metavar="HARNESS", help="the injection point as JSON")
    a = ap.parse_args(argv[1:])

    def L(p):
        return json.loads(sys.stdin.read() if p == "-"
                          else pathlib.Path(p).read_text(errors="replace"))

    if a.off:
        for c in off_cmds():
            print(c)
        return 0
    if a.fired:
        for c in fired_cmds():
            print(c)
        return 0
    if a.has:
        return 0 if specs_of(L(a.has)) else 1
    if a.check:
        bad = check_spec(L(a.check), a.kernel)
        for b in bad:
            print(f"  refused: {b}")
        return 1 if bad else 0
    if a.arm:
        sp = specs_of(L(a.arm))
        if not sp:
            return 1
        for s in sp:
            cmds, why = arm_cmds(s, a.kernel)
            print(f"# {why}", file=sys.stderr)
            for c in cmds:
                print(c)
        return 0
    if a.point:
        sp = specs_of(L(a.point))
        if not sp:
            return 1
        print(json.dumps([point(s, a.kernel) for s in sp], ensure_ascii=False))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
