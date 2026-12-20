"""One prompt, called through LangChain, with the old wrapper's bookkeeping.

`call_one_job` is the Python replacement for the `one()` functions of
`run_codex.sh` (features="s1") and `run_gen.sh` (features="s2").  It keeps the
on-disk contract and the control flow of those loops:

* skip a prompt whose `<base>.json` is already there (resume)
* `.stop` / LLM gate `check` before calling, `note` after
* retries (`TRIES`), sleeping `t*60 s` after a connection problem and
  `t*5 s` otherwise
* one ledger row per attempt in `tokens.jsonl`
* one row per failed attempt in `failures.jsonl`
* `<base>.log`, `.calls`, `HALT.json`, `.stop`
* S2 only: `call/<base>.json`, timeout -> `trim_prompt.py --drop-one` and then
  the effort ladder, `<base>.timeout_exhausted` after the last cut
"""
from __future__ import annotations

import asyncio
import dataclasses
import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
from typing import Any

from . import config as C
from . import llm as L
from . import tracing as T


@dataclasses.dataclass
class CallConfig:
    features: str              # "s1" (run_codex.sh role) or "s2" (run_gen.sh)
    role: str                  # triage|hunt|form|relocate|gen
    agent: str                 # lens / agent name (e.g. memory, triage, gen)
    stage: str                 # s1_<agent> or the S2 STAGE (s2_gen)
    pdir: pathlib.Path
    odir: pathlib.Path
    work: pathlib.Path
    model: str
    effort: str
    schema_path: pathlib.Path
    schema: dict
    system_text: str
    timeout_raw: str
    timeout_s: float
    tries: int
    par: int
    tokens_path: pathlib.Path
    preflight: bool = True
    preflight_cmd: str | None = None
    limit: int = 0
    sleep_scale: float = 1.0
    label: str = "experiment"
    tools_root: str | None = None
    cyber: str = ""            # standard|daybreak_blue|daybreak_red ('' = omit)


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat()


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _python() -> str:
    return sys.executable or "python3"


def append_line(path: pathlib.Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def append_json(path: pathlib.Path, obj: dict) -> None:
    append_line(path, json.dumps(obj, ensure_ascii=False))


# --------------------------------------------------------------------------
# gate

def gate_check(odir: pathlib.Path, stage: str) -> int:
    return subprocess.run(
        [_python(), str(C.BIN / "llm_gate.py"), "check", "--at", str(odir),
         "--stage", stage]).returncode


def gate_note(odir: pathlib.Path, rc: str, stage: str, cid: str, err: str = "") -> int:
    return subprocess.run(
        [_python(), str(C.BIN / "llm_gate.py"), "note", str(rc), "--at", str(odir),
         "--stage", stage, "--id", cid, "--err", str(err or "")[:300]]).returncode


def gate_path(odir: pathlib.Path) -> pathlib.Path:
    r = subprocess.run(
        [_python(), str(C.BIN / "llm_gate.py"), "path", "--at", str(odir)],
        capture_output=True, text=True)
    out = (r.stdout or "").strip()
    return pathlib.Path(out) if out else (odir / "LLM_HALT.json")


def _write_stop(odir: pathlib.Path, msg: str) -> None:
    gp = gate_path(odir)
    (odir / ".stop").write_text(f"{msg} - {gp}\n", encoding="utf-8")
    if gp.is_file():
        try:
            shutil.copyfile(gp, odir / "HALT.json")
        except OSError:
            pass


def write_halt(odir: pathlib.Path, why: str) -> pathlib.Path:
    p = odir / "HALT.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"at": utc_now(), "why": why}, ensure_ascii=False,
                            indent=1) + "\n", encoding="utf-8")
    return p


# --------------------------------------------------------------------------
# output files

def output_ok(out: pathlib.Path) -> bool:
    """True when the answer file exists and is a JSON object (resume test)."""
    try:
        if not out.is_file() or out.stat().st_size == 0:
            return False
        return isinstance(json.loads(out.read_text(encoding="utf-8")), dict)
    except (OSError, ValueError):
        return False


def _write_answer(out: pathlib.Path, parsed: dict) -> None:
    tmp = out.with_name(f".{out.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(parsed, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8")
    os.replace(tmp, out)


# --------------------------------------------------------------------------
# ledger / logs

def _ledger_row(cfg: CallConfig, base: str, try_no: int, ok: bool, effort: str,
                secs: float, prompt_bytes: int, usage: dict) -> dict:
    note = "token usage from the LangChain chat response"
    if usage.get("total_tokens") is None:
        note += " · the provider gave no usage for this call"
    row = {
        "at": now_iso(),
        "stage": cfg.stage,
        "id": base,
        "model": cfg.model,
        "effort": effort,
        "try": try_no,
        "ok": bool(ok),
        "seconds": secs,
        "prompt_bytes": prompt_bytes,
        "total_tokens": usage.get("total_tokens"),
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "note": note,
    }
    if usage.get("reasoning_tokens") is not None:
        row["reasoning_tokens"] = usage["reasoning_tokens"]
    return row


def _attempt_log(cfg: CallConfig, base: str, t: int, effort: str, secs: float,
                 timed_out: bool, exc: BaseException | None, raw: Any,
                 parsed: Any, parsing_error: Any, usage: dict,
                 lookups: dict | None = None) -> str:
    lines = [
        f"[langorch] stage={cfg.stage} prompt={base} try={t}/{cfg.tries} "
        f"model={cfg.model} effort={effort} mode={'agent' if cfg.tools_root else 'call'} "
        f"lookup_root={cfg.tools_root or '-'}",
        f"elapsed_s={secs}",
        "usage input_tokens={} output_tokens={} total_tokens={}".format(
            usage.get("input_tokens"), usage.get("output_tokens"),
            usage.get("total_tokens")),
    ]
    if lookups:
        lines.append("lookups " + " ".join(f"{k}={v}" for k, v in sorted(lookups.items())))
    if timed_out:
        lines.append(f"ERROR: the call was cut at TMO={cfg.timeout_raw} (timeout)")
    if exc is not None:
        lines.append("ERROR: " + L.redact(f"{type(exc).__name__}: {exc}"))
    if parsing_error is not None:
        lines.append("ERROR: " + L.redact(f"structured output failed: {parsing_error}"))
    refusal = L.explicit_refusal(raw) if raw is not None else ""
    if refusal and (parsing_error is not None or not isinstance(parsed, dict)):
        lines.append("REFUSAL: " + L.redact(refusal[:500]))
    if parsed is not None and exc is None and parsing_error is None and not timed_out:
        lines.append("ok: wrote the structured answer")
    return "\n".join(lines) + "\n"


def _trim_prompt(use: pathlib.Path, dst: pathlib.Path) -> bool:
    r = subprocess.run(
        [_python(), str(C.S2 / "bin" / "trim_prompt.py"), str(use), str(dst),
         "--drop-one"], capture_output=True, text=True)
    for stream in (r.stdout, r.stderr):
        if stream and stream.strip():
            print(stream.rstrip(), file=sys.stderr)
    return r.returncode == 0


# --------------------------------------------------------------------------
# the call loop for one prompt

async def call_one_job(cfg: CallConfig, backend, job: dict) -> dict:
    """Run one prompt through retries.  `job` = {"base", "prompt"}."""
    base = str(job["base"])
    prompt_path = pathlib.Path(job["prompt"])
    out = cfg.odir / f"{base}.json"
    fail_log = cfg.odir / "failures.jsonl"

    if output_ok(out):
        return {"base": base, "ok": True, "kind": "", "skipped": True}

    stop = cfg.odir / ".stop"
    if stop.is_file():
        why = stop.read_text(encoding="utf-8", errors="replace").strip()
        print(f"  (x) {base} - there is a stop mark ({why})", file=sys.stderr)
        return {"base": base, "ok": False, "kind": "stopped", "skipped": True}

    if cfg.features == "s2" and (cfg.odir / f"{base}.timeout_exhausted").is_file():
        print(f"  (x) {base} - every step was cut at its limit in this measurement "
              f"(the original, the shortened and the lowered effort). Not calling again",
              file=sys.stderr)
        return {"base": base, "ok": False, "kind": "timeout_exhausted", "skipped": True}

    if await asyncio.to_thread(gate_check, cfg.odir, cfg.stage) != 0:
        print(f"  (x) {base} - the round's LLM gate is closed (not calling)",
              file=sys.stderr)
        return {"base": base, "ok": False, "kind": "gate", "skipped": True}

    use = prompt_path
    trimmed = 0
    effort = cfg.effort
    rc = "other"
    err = ""

    for t in range(1, max(1, cfg.tries) + 1):
        append_line(cfg.odir / ".calls", base)
        try:
            pb = use.stat().st_size
        except OSError:
            pb = 0

        t0 = time.monotonic()
        timed_out = False
        exc: BaseException | None = None
        res: Any = None
        try:
            with T.ltrace(
                    f"{cfg.stage}:{base}", run_type="llm",
                    metadata={"stage": cfg.stage, "role": cfg.role,
                              "agent": cfg.agent, "prompt": base,
                              "model": cfg.model, "effort": effort,
                              "try": t}) as _run:
                res = await asyncio.wait_for(
                    backend.ainvoke(
                        cfg=cfg, system_text=cfg.system_text,
                        user_text=use.read_text(encoding="utf-8"),
                        schema=cfg.schema, prompt_base=base,
                        effort=effort, attempt=t),
                    timeout=(cfg.timeout_s if cfg.timeout_s and cfg.timeout_s > 0
                             else None))
        except asyncio.TimeoutError:
            timed_out = True
        except Exception as e:  # noqa: BLE001 - classified and recorded below
            exc = e
        secs = round(time.monotonic() - t0, 3)

        raw: Any = None
        parsed: Any = None
        parsing_error: Any = None
        if res is not None:
            if isinstance(res, dict) and "parsed" in res:
                raw = res.get("raw")
                parsed = res.get("parsed")
                parsing_error = res.get("parsing_error")
                if hasattr(parsed, "model_dump"):
                    parsed = parsed.model_dump()
            else:
                parsing_error = ValueError(
                    "the model backend returned no {raw, parsed, parsing_error} envelope")

        _empty_usage = {"input_tokens": None, "output_tokens": None,
                        "total_tokens": None, "reasoning_tokens": None}
        if isinstance(res, dict) and isinstance(res.get("usage"), dict):
            usage = dict(_empty_usage, **res["usage"])
        elif raw is not None:
            usage = L.usage_of(raw)
        else:
            usage = _empty_usage

        ok = bool(
            not timed_out and exc is None and parsing_error is None
            and isinstance(parsed, dict) and res is not None)

        # Enforce the role's JSON schema on the parsed object before accepting
        # it: neither with_structured_output(method="json_schema") nor a raw
        # dict passed to ToolStrategy validates the result client-side.
        if ok:
            _verrs = L.schema_errors(parsed, cfg.schema)
            if _verrs:
                ok = False
                parsing_error = ValueError(
                    "the answer does not satisfy the schema: " + "; ".join(_verrs))

        if ok:
            try:
                _write_answer(out, parsed)
            except OSError as e:
                ok = False
                parsing_error = e

        lookups = res.get("lookups") if isinstance(res, dict) else None
        (cfg.odir / f"{base}.log").write_text(
            _attempt_log(cfg, base, t, effort, secs, timed_out, exc, raw,
                         parsed, parsing_error, usage,
                         lookups if isinstance(lookups, dict) else None),
            encoding="utf-8")

        append_json(cfg.tokens_path,
                    _ledger_row(cfg, base, t, ok, effort, secs, pb, usage))

        if cfg.features == "s2":
            (cfg.odir / "call").mkdir(parents=True, exist_ok=True)
            (cfg.odir / "call" / f"{base}.json").write_text(
                json.dumps({"effort": effort, "try": t,
                            "seconds": int(round(secs)), "prompt_bytes": pb,
                            "trimmed": trimmed, "model": cfg.model},
                           ensure_ascii=False) + "\n", encoding="utf-8")

        if ok:
            if t > 1:
                print(f"  ok   {base} ({t} tries)")
            else:
                print(f"  ok   {base}")
            if await asyncio.to_thread(gate_note, cfg.odir, "ok", cfg.stage, base) != 0:
                _write_stop(cfg.odir, "the round's LLM gate closed (limit)")
            return {"base": base, "ok": True, "kind": "", "skipped": False}

        # ---- failure: classify this attempt --------------------------------
        if timed_out:
            rc = "timeout"
            err = (f"the call was cut at TMO={cfg.timeout_raw} (timeout). "
                   "The network did not drop - if the prompt is large or the effort high, "
                   "raise TMO or lower the effort")
            err = err if cfg.features == "s2" else \
                f"the call was cut at TMO={cfg.timeout_raw} (timeout)"
        elif exc is not None:
            rc, err = L.classify_exception(exc)
        elif parsing_error is not None or parsed is None:
            # Only an explicit refusal signal is a cyber_filter; prose in a
            # malformed answer must never be scanned for usage/auth/connection
            # words and close the round's gate.
            refusal = L.explicit_refusal(raw) if raw is not None else ""
            if refusal:
                rc = "cyber_filter"
                err = L.first_line(refusal)
            else:
                rc = "bad_json"
                err = L.first_line(f"the structured output did not parse: {parsing_error}")
        else:
            rc = "other"
            err = "unknown failure"
        err = err[:200] if isinstance(err, str) else L.first_line(str(err))

        if cfg.features == "s2" and out.is_file() and out.stat().st_size:
            try:
                shutil.move(str(out), f"{out}.bad.{t}")
            except OSError:
                pass

        if cfg.features == "s2":
            fail_row = {
                "prompt": base, "try": t, "of": cfg.tries, "kind": rc,
                "seconds": int(round(secs)), "prompt_bytes": pb,
                "effort": effort, "error": err or "unknown",
            }
        else:
            fail_row = {
                "prompt": base, "agent": cfg.agent, "try": t, "of": cfg.tries,
                "kind": rc, "error": err or "unknown",
            }
        append_json(fail_log, fail_row)

        if await asyncio.to_thread(gate_note, cfg.odir, rc, cfg.stage, base, err) != 0:
            _write_stop(cfg.odir, f"the round's LLM gate closed ({rc})")
            break

        if t < cfg.tries:
            wait_s = (t * 60 if rc == "connection" else t * 5) * cfg.sleep_scale
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            if cfg.features == "s2" and rc == "timeout" and trimmed == 0:
                dst = cfg.odir / f"{base}.trim.md"
                if await asyncio.to_thread(_trim_prompt, use, dst):
                    use = dst
                    size = dst.stat().st_size if dst.is_file() else 0
                    print(f"  v {base} - it was cut. Calling again with the prompt "
                          f"stripped of context unrelated to the diagnosis ({size} bytes)",
                          file=sys.stderr)
                else:
                    print(f"  · {base} - there is no section that can be taken out "
                          f"(effort is next)", file=sys.stderr)
                # As in the old wrapper: the trim step was tried once, so a
                # later cut goes to the effort ladder even if nothing was cut.
                trimmed = 1
            elif cfg.features == "s2" and rc == "timeout" and t >= 2:
                new_effort = C.EFFORT_LADDER.get(effort)
                if new_effort:
                    effort = new_effort
                    print(f"  v {base} - cut twice. Calling again with the effort "
                          f"lowered to {effort}", file=sys.stderr)

    if cfg.features == "s2" and rc == "timeout":
        marker = cfg.odir / f"{base}.timeout_exhausted"
        marker.write_text(utc_now() + "\n", encoding="utf-8")
        print(f"  !! {base} - all {cfg.tries} tries were cut at the limit. "
              f"Not calling again in this measurement ({marker})", file=sys.stderr)

    print(f"  FAIL {base} - {cfg.tries} tries failed ({rc}). "
          f"Log: {cfg.odir / (base + '.log')}")
    return {"base": base, "ok": False, "kind": rc, "skipped": False}
