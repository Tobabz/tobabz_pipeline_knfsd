"""LangChain model backend and failure classification.

The model is a `ChatOpenAI` pointed at an OpenAI-compatible endpoint (by
default the local gateway the codex CLI used).  Output is constrained by the
existing JSON schema files through `with_structured_output(method="json_schema")`
with `include_raw=True`, so every call keeps the raw `AIMessage` (and its token
usage) next to the parsed object.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import threading
from typing import Any

from . import config as C
from . import tracing as T


# --------------------------------------------------------------------------
# small helpers

def redact(text: str) -> str:
    out = str(text)
    for k in ("OPENAI_API_KEY", "LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"):
        v = os.environ.get(k) or ""
        if len(v) >= 6:
            out = out.replace(v, "***")
    return out


def first_line(text: str | None, limit: int = 200) -> str:
    s = redact(str(text or "")).strip().splitlines()
    s = s[0].strip() if s else ""
    return s[:limit]


CYBER_HINTS = (
    "flagged for possible cybersecurity risk",
    "cybersecurity risk",
    "cyber security risk",
    "cyber_policy",
    "cyber policy",
    "cybersecurity",
    "content policy",
    "content_policy",
    "policy violation",
    "policy_violation",
    "content_filter",
    "moderation",
    "safety filter",
    "safety check",
    "safety system",
    "safety policy",
    "refusal",
    "can't help with",
    "cannot help with",
    "can't assist",
    "cannot assist",
    "unable to assist",
    "i'm unable to help",
    "i am unable to help",
    "i cannot provide",
    "i can't provide",
)
USAGE_HINTS = (
    "usage limit",
    "usage_limit",
    "purchase more credits",
    "insufficient quota",
    "insufficient_quota",
    "exceeded your current quota",
    "billing",
)
AUTH_HINTS = (
    "invalid api key",
    "incorrect api key",
    "invalid_api_key",
    "authentication failed",
    "authentication error",
    "unauthorized",
    "permission denied",
)
CONNECTION_HINTS = (
    "reconnecting",
    "stream disconnected",
    "connection",
    "timed out",
    "timeout",
    " 502",
    " 503",
    " 504",
    " 429",
    "rate limit",
    "overloaded",
)
TIMEOUT_NAMES = (
    "APITimeoutError",
    "TimeoutError",
    "TimeoutException",
    "ReadTimeout",
    "ConnectTimeout",
    "WriteTimeout",
    "PoolTimeout",
)


def classify_text(text: str | None, *, default: str = "other") -> tuple[str, str]:
    """Map a provider error/refusal string to one of the ledger failure kinds."""
    raw = str(text or "")
    low = raw.lower()
    for rc, hints in (("cyber_filter", CYBER_HINTS), ("usage_limit", USAGE_HINTS),
                      ("auth", AUTH_HINTS), ("connection", CONNECTION_HINTS)):
        if any(h in low for h in hints):
            return rc, first_line(raw)
    return default, first_line(raw)


def classify_exception(exc: BaseException) -> tuple[str, str]:
    """Classify a raised exception without depending on codex CLI log lines.

    Kinds used by `bin/llm_gate.py`: usage_limit, auth (both hard-halt),
    cyber_filter, connection, timeout, bad_json, other.
    """
    name = type(exc).__name__
    msg = str(exc) or name
    status: int | None = None
    try:
        sc = getattr(exc, "status_code", None)
        if sc is not None:
            status = int(sc)
    except (TypeError, ValueError):
        status = None

    # A provider/client timeout is not the local whole-call TMO cut.  The old
    # wrapper classified log lines containing "timed out"/"timeout" as a
    # connection problem (and retried); only GNU timeout's exit 124 meant
    # `timeout` (the S2 trim / effort-ladder / timeout_exhausted path).
    if isinstance(exc, TimeoutError) or name in TIMEOUT_NAMES:
        return "connection", first_line(msg)

    low = (name + " " + msg).lower()
    if name in ("RateLimitError", "RateLimitException") or status == 429:
        if any(h in low for h in USAGE_HINTS):
            return "usage_limit", first_line(msg)
        # A plain 429 was retried as a connection problem by the old wrapper.
        return "connection", first_line(msg)

    if name in ("AuthenticationError", "PermissionDeniedError", "PermissionDenied") \
            or status in (401, 403):
        return "auth", first_line(msg)

    rc, detail = classify_text(msg, default="other")
    if rc != "other":
        return rc, detail

    if name in ("APIConnectionError", "InternalServerError", "ServiceUnavailableError") \
            or (status is not None and (status >= 500 or status in (408, 409))):
        return "connection", first_line(msg)

    return "other", first_line(msg)


REFUSAL_PHRASES = (
    "i can't help",
    "i cannot help",
    "i can't assist",
    "i cannot assist",
    "unable to assist",
    "unable to help",
    "i'm unable to",
    "i am unable to",
    "i cannot provide",
    "i can't provide",
    "i won't be able",
    "against my policy",
    "not able to help",
)


def _refusal_blocks(content: Any) -> list[str]:
    out: list[str] = []
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict):
                if str(block.get("type") or "") == "refusal" or "refusal" in block:
                    v = block.get("refusal") or block.get("text") or ""
                    if isinstance(v, str) and v.strip():
                        out.append(v)
    return out


def explicit_refusal(raw: Any) -> str:
    """A model refusal signalled by the message itself (not arbitrary text).

    Only structured refusal fields/blocks, a refusal/content_filter finish
    reason, or a short plain-text message that is itself a refusal phrase is
    reported.  Ordinary prose in a malformed JSON answer is never treated as a
    provider refusal/usage/auth error.
    """
    if raw is None:
        return ""
    bits: list[str] = []
    signalled = False
    v = getattr(raw, "refusal", None)
    if isinstance(v, str) and v.strip():
        bits.append(v)
        signalled = True
    ak = getattr(raw, "additional_kwargs", None) or {}
    if isinstance(ak, dict):
        if isinstance(ak.get("refusal"), str) and ak["refusal"].strip():
            bits.append(ak["refusal"])
            signalled = True
    rm = getattr(raw, "response_metadata", None) or {}
    if isinstance(rm, dict):
        if isinstance(rm.get("refusal"), str) and rm["refusal"].strip():
            bits.append(rm["refusal"])
            signalled = True
        fr = str(rm.get("finish_reason") or rm.get("normalized_finish_reason") or "").lower()
        if fr in ("refusal", "content_filter"):
            bits.append(fr)
            signalled = True
        inc = rm.get("incomplete_details")
        if isinstance(inc, dict) and str(inc.get("reason") or "") == "content_filter":
            bits.append("content_filter")
            signalled = True
    content = getattr(raw, "content", None)
    for b in _refusal_blocks(content):
        bits.append(b)
        signalled = True
    try:
        blocks = getattr(raw, "content_blocks", None)
    except Exception:
        blocks = None
    for b in _refusal_blocks(blocks):
        bits.append(b)
        signalled = True
    if signalled:
        return " ".join(bits) if bits else "refusal"
    if isinstance(content, str):
        low = content.strip().lower()
        if 0 < len(low) <= 2000 and any(p in low for p in REFUSAL_PHRASES):
            return content[:500]
    return ""


def refusal_text(raw: Any) -> str:
    """Backward-compatible alias: explicit refusal text of an AIMessage."""
    return explicit_refusal(raw)


def usage_of(raw: Any) -> dict:
    """Token usage from an `AIMessage` (input/output split when available)."""
    um = getattr(raw, "usage_metadata", None) or {}
    if not isinstance(um, dict):
        um = {}
    rm = getattr(raw, "response_metadata", None) or {}
    if not isinstance(rm, dict):
        rm = {}
    tu = rm.get("token_usage") or rm.get("usage") or {}
    if not isinstance(tu, dict):
        tu = {}

    inp = um.get("input_tokens", tu.get("input_tokens", tu.get("prompt_tokens")))
    outp = um.get("output_tokens", tu.get("output_tokens", tu.get("completion_tokens")))
    tot = um.get("total_tokens", tu.get("total_tokens"))
    inp = int(inp) if isinstance(inp, (int, float)) and not isinstance(inp, bool) else None
    outp = int(outp) if isinstance(outp, (int, float)) and not isinstance(outp, bool) else None
    if isinstance(tot, (int, float)) and not isinstance(tot, bool):
        tot = int(tot)
    elif inp is not None and outp is not None:
        tot = inp + outp
    else:
        tot = None
    od = um.get("output_token_details") or {}
    reasoning = od.get("reasoning") if isinstance(od, dict) else None
    reasoning = int(reasoning) if isinstance(reasoning, (int, float)) and not isinstance(reasoning, bool) else None
    return {
        "input_tokens": inp,
        "output_tokens": outp,
        "total_tokens": tot,
        "reasoning_tokens": reasoning,
    }


def usage_of_messages(messages: list) -> dict:
    """Sum the token usage of every AI message of a tool-calling agent run."""
    inp = outp = tot = reasoning = 0
    seen = False
    seen_reason = False
    for m in messages or []:
        um = getattr(m, "usage_metadata", None)
        if not isinstance(um, dict):
            continue
        if not any(k in um for k in ("input_tokens", "output_tokens", "total_tokens")):
            continue
        seen = True

        def _num(v):
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

        i, o, t = _num(um.get("input_tokens")), _num(um.get("output_tokens")), _num(um.get("total_tokens"))
        inp += i or 0
        outp += o or 0
        tot += t if t is not None else ((i or 0) + (o or 0))
        od = um.get("output_token_details") or {}
        r = od.get("reasoning") if isinstance(od, dict) else None
        if isinstance(r, (int, float)) and not isinstance(r, bool):
            reasoning += int(r)
            seen_reason = True
    if not seen:
        return {"input_tokens": None, "output_tokens": None,
                "total_tokens": None, "reasoning_tokens": None}
    return {
        "input_tokens": inp,
        "output_tokens": outp,
        "total_tokens": tot,
        "reasoning_tokens": reasoning if seen_reason else None,
    }


def schema_errors(parsed: Any, schema: dict) -> list[str]:
    """Validate a parsed answer against the role's JSON schema.

    LangChain's JSON-schema structured-output path does not enforce the schema
    on the parsed object by itself (and a raw dict passed to `ToolStrategy` is
    returned as-is), so the runner checks the answer before it is accepted.
    Returns a short list of messages; empty means valid.
    """
    try:
        import jsonschema
    except Exception as e:  # pragma: no cover - requirements pin jsonschema
        return [f"the schema validator (jsonschema) is not available: {e}"]
    try:
        validator = jsonschema.Draft202012Validator(schema)
        errs: list[str] = []
        for e in sorted(validator.iter_errors(parsed), key=lambda e: list(e.path)):
            loc = "$" + "".join(
                f"[{p}]" if isinstance(p, int) else f".{p}" for p in e.path)
            errs.append(f"{loc}: {e.message}")
            if len(errs) >= 5:
                break
        return errs
    except Exception as e:
        return [f"schema validation failed: {e}"]


def make_kernel_tools(tools_root: str) -> list:
    """Read-only lookup tools over the kernel source tree.

    The S1 role instructions describe a read-only lookup tool over the kernel
    tree that the session was given access to (`codex exec --add-dir` had the
    same role).  These are the LangChain equivalents: read a numbered slice of
    a file, grep the tree, list a directory.  Every path is confined to
    `tools_root`; nothing can be written or executed.
    """
    from langchain_core.tools import StructuredTool

    root = pathlib.Path(tools_root).resolve()

    def _resolve(path: str) -> pathlib.Path | None:
        try:
            raw = str(path or "").strip()
            if not raw:
                return None
            p = pathlib.Path(raw)
            if not p.is_absolute():
                parts = p.parts
                if parts and parts[0] == root.name:
                    p = pathlib.Path(*parts[1:]) if len(parts) > 1 else pathlib.Path(".")
                cand = (root / p).resolve()
            else:
                cand = p.resolve()
            if cand != root and root not in cand.parents:
                return None
            return cand
        except (OSError, ValueError):
            return None

    def read_kernel_file(path: str, start_line: int = 1, end_line: int = 0) -> str:
        target = _resolve(path)
        if target is None or not target.is_file():
            return f"ERROR: {path!r} is not a file under the read-only kernel tree {root}"
        try:
            start = max(1, int(start_line or 1))
            end = int(end_line or 0)
        except (TypeError, ValueError):
            return "ERROR: start_line and end_line must be integers"
        if end and end < start:
            return f"ERROR: end_line ({end}) is before start_line ({start})"
        if end and (end - start + 1) > 2000:
            return (f"ERROR: {end - start + 1} lines is too many for one call "
                    f"(at most 2000). Ask for a smaller window with start_line/end_line.")
        out: list[str] = []
        try:
            with target.open("r", encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if n < start:
                        continue
                    if end and n > end:
                        break
                    if not end and len(out) >= 2000:
                        return ("ERROR: the file has more than 2000 lines from start_line; "
                                "ask for a window of at most 2000 lines with "
                                "start_line/end_line.")
                    s = line.rstrip("\n").rstrip("\r")
                    if len(s) > 2000:
                        s = s[:2000] + " ...[line truncated]"
                    out.append(f"{n:04d}| {s}")
        except OSError as e:
            return f"ERROR: could not read {path!r}: {e}"
        if not out:
            return f"(no lines: start_line {start} is past the end of the file)"
        return "\n".join(out)

    def grep_kernel(pattern: str, path: str = ".", max_matches: int = 100) -> str:
        target = _resolve(path)
        if target is None or not target.exists():
            return f"ERROR: {path!r} is not under the read-only kernel tree {root}"
        try:
            limit = max(1, min(500, int(max_matches or 100)))
        except (TypeError, ValueError):
            limit = 100
        try:
            rel = "." if target == root else str(target.relative_to(root))
        except ValueError:
            return f"ERROR: {path!r} is not under the read-only kernel tree {root}"
        cmd = ["grep", "-rInE", "--", str(pattern), rel]
        out: list[str] = []
        proc = None
        timed_out = [False]
        timer = None
        err_txt = ""
        try:
            proc = subprocess.Popen(cmd, cwd=str(root), stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True,
                                    errors="replace")

            def _kill():
                timed_out[0] = True
                try:
                    proc.kill()
                except OSError:
                    pass

            timer = threading.Timer(25.0, _kill)
            timer.daemon = True
            timer.start()
            assert proc.stdout is not None
            for line in proc.stdout:
                s = line.rstrip("\n").replace("\r", "")
                if s.startswith("./"):
                    s = s[2:]
                out.append(s[:600])
                if len(out) >= limit:
                    break
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if (proc.returncode not in (0, 1) and not timed_out[0]
                    and proc.stderr is not None):
                try:
                    err_txt = proc.stderr.read()
                except (OSError, ValueError):
                    err_txt = ""
        except OSError as e:
            return f"ERROR: grep could not run: {e}"
        finally:
            if timer is not None:
                timer.cancel()
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except OSError:
                        pass
        if timed_out[0] and not out:
            return "ERROR: grep timed out - narrow the path or pattern"
        if timed_out[0]:
            out.append("... (grep hit the 25 s time limit; narrow the path or pattern)")
        if not out:
            if str(err_txt).strip():
                return "ERROR: grep failed: " + str(err_txt).strip().splitlines()[0][:300]
            return "(no matches)"
        text = "\n".join(out)
        if len(out) >= limit:
            text += f"\n... (stopped at {limit} matches; narrow the pattern or path)"
        return text

    def list_kernel_dir(path: str = ".") -> str:
        target = _resolve(path)
        if target is None or not target.is_dir():
            return f"ERROR: {path!r} is not a directory under the read-only kernel tree {root}"
        try:
            names = sorted(target.iterdir(), key=lambda p: p.name)
        except OSError as e:
            return f"ERROR: could not list {path!r}: {e}"
        rows = [n.name + ("/" if n.is_dir() else "") for n in names[:500]]
        text = "\n".join(rows) if rows else "(empty)"
        if len(names) > 500:
            text += f"\n... ({len(names)} entries in total; only the first 500 are shown)"
        return text

    root_desc = (f"The read-only kernel source tree is rooted at `{root}` "
                 f"(tree name `{root.name}`); paths are relative to that root "
                 f"(e.g. `fs/nfsd/nfs4state.c`) or absolute under it.")
    return [
        StructuredTool.from_function(
            read_kernel_file, name="read_kernel_file",
            description=("Read lines from a file in the kernel source tree. " + root_desc +
                         " start_line/end_line are 1-based and inclusive; end_line=0 "
                         "reads to the end (at most 2000 lines per call). Returned "
                         "lines are prefixed 'NNNN| ' where NNNN is the line number; "
                         "the prefix is not part of the source.")),
        StructuredTool.from_function(
            grep_kernel, name="grep_kernel",
            description=("Search the kernel source tree with grep -E (recursive, "
                         "line numbers, case-sensitive). " + root_desc +
                         " Returns 'path:line:text' rows, at most max_matches "
                         "(default 100, max 500).")),
        StructuredTool.from_function(
            list_kernel_dir, name="list_kernel_dir",
            description=("List one directory of the kernel source tree. " + root_desc)),
    ]


def access_programs_extra(cyber: str | None) -> dict | None:
    """Top-level extra_body for the Responses API access_programs field.

    The codex CLI's `--cyber-access-program <PROGRAM>` becomes the Responses API
    top-level `access_programs: {"cyber": "<PROGRAM>"}` field (opencodex reads
    `body.access_programs.cyber`; the accepted programs are standard,
    daybreak_blue and daybreak_red).  Empty/unset means omit the field.
    """
    v = str(cyber or "").strip()
    if not v:
        return None
    return {"access_programs": {"cyber": v}}


# --------------------------------------------------------------------------
# backend

class OpenAIBackend:
    """LangChain `ChatOpenAI` backend (structured call or lookup-tool agent)."""

    name = "openai"

    def __init__(self, base_url: str | None = None, api_key: str | None = None,
                 use_responses_api: bool | None = None):
        gb, gk, gr = C.gateway()
        self.base_url = base_url or gb
        self.api_key = api_key or gk
        self.use_responses_api = gr if use_responses_api is None else bool(use_responses_api)

    def _chat_model(self, *, model: str, effort: str | None, timeout_s: float,
                    cyber: str = ""):
        from langchain_openai import ChatOpenAI

        # The outer asyncio.wait_for in the runner is the TMO cut (the old GNU
        # timeout 124).  Give the HTTP client a little more than TMO so a
        # local cut is reported as `timeout` rather than racing the client's
        # own APITimeoutError (which is retried as a connection problem).
        inner = None
        if timeout_s and float(timeout_s) > 0:
            inner = float(timeout_s) + max(5.0, min(60.0, float(timeout_s) * 0.1))
        extra = access_programs_extra(cyber)
        # access_programs is a Responses API top-level field (codex only sent
        # it on Responses requests); force the Responses transport when a
        # program is requested.
        use_responses = self.use_responses_api or (extra is not None)
        return ChatOpenAI(
            model=model,
            base_url=self.base_url,
            api_key=self.api_key,
            reasoning_effort=effort or None,
            timeout=inner,
            max_retries=0,
            use_responses_api=use_responses,
            **({'extra_body': extra} if extra else {}),
        )

    def _structured(self, *, model: str, effort: str | None, timeout_s: float,
                    schema: dict, cyber: str = ""):
        chat = self._chat_model(model=model, effort=effort, timeout_s=timeout_s,
                                cyber=cyber)
        # LangChain converts the dict schema through `convert_to_openai_tool`,
        # which needs a top-level `title` (it becomes the schema name).  The
        # repo schemas do not carry one; add a neutral title on a copy - it is
        # an annotation only and does not change the contract.
        api_schema = dict(schema)
        api_schema.setdefault("title", "structured_output")
        # strict=True makes the provider enforce the JSON schema (all required
        # fields, no extra properties), as codex --output-schema did.  With the
        # default None the model can omit required fields; the runner's own
        # jsonschema check then rejects the answer as bad_json.
        return chat.with_structured_output(api_schema, method="json_schema",
                                           include_raw=True, strict=True)

    async def _ainvoke_structured(self, *, cfg, system_text: str, user_text: str,
                                  schema: dict, prompt_base: str, effort: str,
                                  attempt: int) -> dict:
        from langchain_core.messages import HumanMessage, SystemMessage
        from langchain_core.runnables import RunnableLambda

        structured = self._structured(
            model=cfg.model, effort=effort, timeout_s=cfg.timeout_s, schema=schema,
            cyber=getattr(cfg, "cyber", ""))
        # The prompt text is free text (kernel source, quotes, braces): plain
        # messages are built with a lambda instead of a formatting template.
        messages = RunnableLambda(
            lambda d: [SystemMessage(content=d["system"]), HumanMessage(content=d["user"])])
        chain = messages | structured
        rc = T.call_config(
            cfg.stage, prompt_base, model=cfg.model, effort=effort, odir=cfg.odir,
            role=cfg.role, extra={"agent": cfg.agent, "attempt": attempt})
        return await chain.ainvoke(
            {"system": system_text, "user": user_text}, config=rc)

    async def _ainvoke_agent(self, *, cfg, system_text: str, user_text: str,
                             schema: dict, prompt_base: str, effort: str,
                             attempt: int) -> dict:
        """LangChain `create_agent` with the read-only kernel lookup tools."""
        from langchain.agents import create_agent
        from langchain.agents.structured_output import ToolStrategy
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

        api_schema = dict(schema)
        api_schema.setdefault("title", "structured_output")
        chat = self._chat_model(model=cfg.model, effort=effort, timeout_s=cfg.timeout_s,
                                cyber=getattr(cfg, "cyber", ""))
        agent = create_agent(
            chat, tools=make_kernel_tools(cfg.tools_root), system_prompt=system_text,
            response_format=ToolStrategy(api_schema), name=f"langorch_{cfg.role}")
        rc = T.call_config(
            cfg.stage, prompt_base, model=cfg.model, effort=effort, odir=cfg.odir,
            role=cfg.role,
            extra={"agent": cfg.agent, "attempt": attempt, "mode": "lookup-tools"})
        rc["recursion_limit"] = 80
        result = await agent.ainvoke({"messages": [HumanMessage(content=user_text)]},
                                     config=rc)
        msgs = result.get("messages", []) if isinstance(result, dict) else []
        parsed = result.get("structured_response") if isinstance(result, dict) else None
        if hasattr(parsed, "model_dump"):
            parsed = parsed.model_dump()
        raw = None
        for m in reversed(msgs):
            if isinstance(m, AIMessage):
                raw = m
                break
        usage = usage_of_messages(msgs)
        lookups: dict[str, int] = {}
        for m in msgs:
            if isinstance(m, ToolMessage):
                nm = getattr(m, "name", None)
                if isinstance(nm, str) and nm in ("read_kernel_file", "grep_kernel",
                                                 "list_kernel_dir"):
                    lookups[nm] = lookups.get(nm, 0) + 1
        if parsed is None:
            return {
                "raw": raw, "parsed": None, "usage": usage, "lookups": lookups,
                "parsing_error": ValueError(
                    "the agent finished without a structured response"),
            }
        return {"raw": raw, "parsed": parsed, "parsing_error": None,
                "usage": usage, "lookups": lookups}

    async def ainvoke(self, *, cfg, system_text: str, user_text: str,
                      schema: dict, prompt_base: str,
                      effort: str | None = None, attempt: int = 1) -> dict:
        """One structured call.  Returns {raw, parsed, parsing_error[, usage]}."""
        T.configure()
        eff = effort or cfg.effort
        tools_root = getattr(cfg, "tools_root", None)
        if tools_root and os.path.isdir(tools_root):
            return await self._ainvoke_agent(
                cfg=cfg, system_text=system_text, user_text=user_text,
                schema=schema, prompt_base=prompt_base, effort=eff, attempt=attempt)
        return await self._ainvoke_structured(
            cfg=cfg, system_text=system_text, user_text=user_text,
            schema=schema, prompt_base=prompt_base, effort=eff, attempt=attempt)
