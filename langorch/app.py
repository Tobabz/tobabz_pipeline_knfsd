"""Entry-point logic for the two ported shell launchers.

`run_codex_role` replaces the body of `1_.../bin/run_codex.sh` (roles triage,
hunt, form, relocate) and `run_gen` replaces `2_.../bin/run_gen.sh` (the S2
generation call).  Both build the same `CallConfig`, run the S1-only or
S2-only preflight, then hand the per-prompt fan-out to the LangGraph graph in
`graph.py`.  Return values are process exit codes (0, 1, 2, 3) like the old
scripts.
"""
from __future__ import annotations

import asyncio
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys

from . import config as C
from . import graph as G
from . import runner as R
from . import tracing as T
from .llm import OpenAIBackend


def _python() -> str:
    return sys.executable or "python3"


def _prompts(pdir: pathlib.Path) -> list[pathlib.Path]:
    return sorted(pathlib.Path(pdir).glob("*.md"), key=lambda p: p.name)


def _top_json_count(odir: pathlib.Path, exclude: tuple[str, ...]) -> int:
    return sum(1 for f in odir.glob("*.json") if f.name not in exclude)


def _run_preflight_cmd(cmd: str, out_json: pathlib.Path) -> int:
    """Run `$PREFLIGHT_CMD "$answer"` without a shell (the old expansion
    word-split the variable; operators inside it were not interpreted)."""
    try:
        argv = shlex.split(cmd)
    except ValueError as e:
        print(f"cannot parse PREFLIGHT_CMD: {e}", file=sys.stderr)
        return 2
    if not argv:
        return 0
    try:
        return subprocess.run(argv + [str(out_json)]).returncode
    except OSError as e:
        print(f"cannot run PREFLIGHT_CMD ({argv[0]}): {e}", file=sys.stderr)
        return 127


def _backend(backend):
    return backend if backend is not None else OpenAIBackend()


def _print_halt(odir: pathlib.Path, why_lines: str | None = None) -> None:
    if why_lines:
        print(why_lines, file=sys.stderr)
    print(f"!! HALT — {odir / 'HALT.json'}", file=sys.stderr)


# --------------------------------------------------------------------------
# S1 entry: run_codex.sh

def _compose_s1_system(role: str, agent: str, work: pathlib.Path) -> str:
    """Write work/AGENTS.md and return its text exactly as the shell did."""
    work.mkdir(parents=True, exist_ok=True)
    policy = work / ".policy.md"

    def make_policy() -> None:
        r = subprocess.run([_python(), str(C.S1 / "bin" / "oracle_policy.py")],
                           stdout=subprocess.PIPE)
        if r.returncode != 0:
            raise RuntimeError("cannot build the oracle policy (lab.json)")
        policy.write_bytes(r.stdout)

    if role == "hunt":
        make_policy()
        parts = [C.S1 / "agents" / "common.md", policy,
                 C.S1 / "agents" / agent / "AGENTS.md"]
        data = b"".join(p.read_bytes() for p in parts)
        (work / "AGENTS.md").write_bytes(data)
    elif role == "relocate":
        src = C.S1 / "agents" / "relocate" / "AGENTS.md"
        shutil.copyfile(src, work / "AGENTS.md")
        data = src.read_bytes()
    else:
        make_policy()
        parts = [C.S1 / "agents" / agent / "AGENTS.md", policy]
        data = b"".join(p.read_bytes() for p in parts)
        (work / "AGENTS.md").write_bytes(data)
    return data.decode("utf-8")


async def run_codex_role(role: str, pdir, odir, *, agent: str | None = None,
                         limit: int = 0, backend=None,
                         sleep_scale: float | None = None) -> int:
    """Replacement for `1_.../bin/run_codex.sh <role> <pdir> <odir> ...`."""
    model = C.require_model()
    if role not in C.ROLE_EFFORTS:
        print("role is triage|hunt|form|relocate", file=sys.stderr)
        return 2
    if role == "hunt":
        if not agent:
            print("agent is missing - give the lens (memory|lifetime|concurrency)",
                  file=sys.stderr)
            return 2
    elif not agent:
        agent = "form" if role == "form" else role

    pdir = pathlib.Path(pdir)
    odir = pathlib.Path(odir)
    effort = C.ROLE_EFFORTS[role]
    tries = C.int_env("TRIES", 3)
    tmo_raw, tmo_s = C.parse_tmo(os.environ.get("TMO"), "30m")
    par = C.int_env("PAR", 4)
    tokens_path = pathlib.Path(os.environ.get("TOKENS") or (odir / "tokens.jsonl"))
    label = os.environ.get("LABEL") or "experiment"
    _cyber_env = os.environ.get("CYBER") or ""
    cyber = ""  # not sent by the LangChain client; run.json records it as unused
    if _cyber_env:
        print("warning: CYBER is set but the LangChain runtime does not send "
              "the codex-only --cyber-access-program field (access_programs) - "
              "ignoring it", file=sys.stderr)
    preflight = C.preflight_enabled()
    preflight_cmd = os.environ.get("PREFLIGHT_CMD") or None
    limit = int(limit or 0)
    if sleep_scale is None:
        sleep_scale = C.float_env("LANGORCH_SLEEP_SCALE", 1.0)

    work = odir / f".agent-{agent}"
    work.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)

    # The S1 role instructions tell the model it can read the kernel tree with
    # a read-only lookup tool (the old wrapper gave codex --add-dir $SRCDIR).
    # When the tree is present we give the LangChain agent the same access:
    # read_kernel_file / grep_kernel / list_kernel_dir, confined to this root.
    kroot = os.environ.get("KERNEL_SRC") or str(
        C.ROOT / "0_Pipeline_Preparation" / "work" / "src" / "linux-7.3.1")
    kpath = pathlib.Path(kroot)
    if not kpath.is_absolute():
        kpath = pathlib.Path.cwd() / kpath
    kpath = kpath.resolve()
    tools_root = str(kpath) if kpath.is_dir() else None
    if tools_root is None:
        if not C.env_flag("LANGORCH_ALLOW_NO_KERNEL", False):
            print(f"the kernel source tree ({kpath}) is not there - the S1 role "
                  f"instructions need the read-only lookup tools. Set KERNEL_SRC to "
                  f"the kernel tree, or LANGORCH_ALLOW_NO_KERNEL=1 to run single "
                  f"calls without tools on purpose", file=sys.stderr)
            return 1
        print(f"warning: the kernel source tree ({kpath}) is not there - running "
              f"without the read-only lookup tools (LANGORCH_ALLOW_NO_KERNEL=1)",
              file=sys.stderr)

    schema_path = C.S1 / "schemas" / f"{role}.json"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"cannot read the output schema {schema_path}: {e}", file=sys.stderr)
        return 1
    try:
        system_text = _compose_s1_system(role, agent, work)
    except (OSError, RuntimeError) as e:
        print(f"cannot compose the agent instructions: {e}", file=sys.stderr)
        return 1

    # provenance stamp (same arguments as the shell wrapper passed; `cyber` is
    # empty because the LangChain client has no access_programs field)
    stamp = [_python(), str(C.S1 / "bin" / "stamp_run.py"),
             "--out", str(odir), "--stage", role, "--label", label,
             "--in-dir", str(pdir), "--model", model, "--effort", effort,
             "--cyber", cyber, "--agent", agent]
    if subprocess.run(stamp, env=dict(os.environ, LABEL=label)).returncode != 0:
        return 1

    prompts = _prompts(pdir)
    if limit > 0:
        prompts = prompts[:limit]
    jobs = [{"base": p.stem, "prompt": str(p)} for p in prompts]

    cfg = R.CallConfig(
        features="s1", role=role, agent=agent, stage=f"s1_{agent}",
        pdir=pdir, odir=odir, work=work, model=model, effort=effort,
        schema_path=schema_path, schema=schema, system_text=system_text,
        timeout_raw=tmo_raw, timeout_s=tmo_s, tries=tries, par=par,
        tokens_path=tokens_path, preflight=preflight,
        preflight_cmd=preflight_cmd, limit=limit, sleep_scale=sleep_scale,
        label=label, tools_root=tools_root)

    print(f"{role} / {agent} / {effort} / {model} - {len(prompts)} prompts, "
          f"{par} at a time", flush=True)
    backend = _backend(backend)

    # preflight: one prompt all the way through before the rest start
    if (preflight and len(jobs) > 1
            and _top_json_count(odir, ("run.json", "failures.jsonl")) == 0):
        first = jobs[0]
        print(f"-- preflight - running one {first['base']} all the way through",
              flush=True)
        _ok = bool((await R.call_one_job(cfg, backend, first)).get("ok"))
        if _ok and preflight_cmd:
            if _run_preflight_cmd(preflight_cmd, odir / f"{first['base']}.json") != 0:
                _ok = False
        if not _ok:
            R.write_halt(
                odir,
                f"preflight: the first one, {first['base']}, ended in a machine error "
                f"- not starting the other {len(prompts)}")
            _print_halt(odir)
            return 3
        print("   preflight passed - starting the rest", flush=True)

    await G.run_fanout(cfg, backend, jobs)

    done_n = sum(1 for j in jobs if R.output_ok(odir / f"{j['base']}.json"))
    print(f"done: {done_n} / {len(prompts)}")
    if done_n < len(prompts):
        print(f"!! {len(prompts) - done_n} of {len(prompts)} failed even after "
              f"{tries} tries")
        fail_log = odir / "failures.jsonl"
        if fail_log.is_file() and fail_log.stat().st_size:
            print(f"   recorded: {fail_log}")
        return 1
    return 0


# --------------------------------------------------------------------------
# S2 entry: run_gen.sh

async def run_gen(pdir, odir, *, backend=None,
                  sleep_scale: float | None = None) -> int:
    """Replacement for `2_.../bin/run_gen.sh <prompt_dir> <out_dir>`."""
    model = C.require_model()
    effort = os.environ.get("EFFORT") or C.DEFAULT_GEN_EFFORT
    par = C.int_env("PAR", 4)
    tries = C.int_env("TRIES", 3)
    tmo_raw, tmo_s = C.parse_tmo(os.environ.get("TMO"), "30m")
    preflight = C.preflight_enabled()
    preflight_cmd = os.environ.get("PREFLIGHT_CMD") or None
    if sleep_scale is None:
        sleep_scale = C.float_env("LANGORCH_SLEEP_SCALE", 1.0)
    _cyber = os.environ.get("CYBER") or ""  # accepted for compatibility, unused

    pdir = pathlib.Path(pdir)
    odir = pathlib.Path(odir)
    work = odir / ".agent"
    work.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)

    agents_md = pathlib.Path(os.environ.get("AGENTS_MD") or (C.S2 / "agents" / "gen" / "AGENTS.md"))
    try:
        shutil.copyfile(agents_md, work / "AGENTS.md")
        system_text = agents_md.read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read the system prompt {agents_md}: {e}", file=sys.stderr)
        return 1

    schema_path = pathlib.Path(os.environ.get("SCHEMA") or (C.S2 / "schemas" / "gen.json"))
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"cannot read the output schema {schema_path}: {e}", file=sys.stderr)
        return 1

    stage = os.environ.get("STAGE") or "s2_gen"
    tokens_path = pathlib.Path(os.environ.get("TOKENS") or (odir / "tokens.jsonl"))

    prompts = _prompts(pdir)
    jobs = [{"base": p.stem, "prompt": str(p)} for p in prompts]

    cfg = R.CallConfig(
        features="s2", role="gen", agent="gen", stage=stage, pdir=pdir,
        odir=odir, work=work, model=model, effort=effort,
        schema_path=schema_path, schema=schema, system_text=system_text,
        timeout_raw=tmo_raw, timeout_s=tmo_s, tries=tries, par=par,
        tokens_path=tokens_path, preflight=preflight,
        preflight_cmd=preflight_cmd, sleep_scale=sleep_scale,
        label=os.environ.get("LABEL") or "experiment")

    print(f"gen / {effort} / {model} - {len(prompts)} prompts, "
          f"{par} at a time", flush=True)
    backend = _backend(backend)

    if (preflight and len(jobs) > 1
            and _top_json_count(odir, ("run.json",)) == 0):
        first = jobs[0]
        print(f"-- preflight - calling one {first['base']} and running it through "
              f"the schema, the assembly and the static checks", flush=True)
        if not (await R.call_one_job(cfg, backend, first)).get("ok"):
            R.write_halt(
                odir,
                f"preflight: the first call gave no answer ({first['base']}). "
                f"It is a machine error, so the other {len(prompts)} are not started")
            _print_halt(odir)
            return 3
        if preflight_cmd:
            if _run_preflight_cmd(preflight_cmd, odir / f"{first['base']}.json") != 0:
                R.write_halt(
                    odir,
                    f"preflight: the first answer ({first['base']}) died of a "
                    f"**machine error** in the assembly or static checks. "
                    f"The other {len(prompts)} are not started")
                _print_halt(odir)
                return 3
        print("   preflight passed - starting the rest", flush=True)

    await G.run_fanout(cfg, backend, jobs)

    done_n = sum(1 for j in jobs if R.output_ok(odir / f"{j['base']}.json"))
    print(f"done: {done_n} / {len(prompts)}")
    return 0 if done_n == len(prompts) else 1
