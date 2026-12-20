"""Tests for the LangChain/LangGraph runtime (no network unless LANGS_IT=1)."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import pathlib
import subprocess
import sys
import types
from langchain_core.tools import BaseTool

import pytest
from langchain_core.messages import AIMessage

import langorch
from langorch import app as A
from langorch import config as C
from langorch import graph as G
from langorch import llm as L
from langorch import runner as R
from langorch import tracing as T

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _langorch_state_dir(tmp_path, monkeypatch):
    """Keep LangGraph checkpointer databases out of the repo during tests."""
    monkeypatch.setenv("LANGORCH_STATE_DIR", str(tmp_path / "_langgraph_state"))


SIMPLE_SCHEMA = {
    "title": "test_out",
    "type": "object",
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
    "additionalProperties": False,
}


def ok_envelope(parsed=None, *, usage=(5, 3)):
    parsed = {"ok": True} if parsed is None else parsed
    raw = AIMessage(
        content=json.dumps(parsed),
        usage_metadata={"input_tokens": usage[0], "output_tokens": usage[1],
                        "total_tokens": usage[0] + usage[1]})
    return {"raw": raw, "parsed": parsed, "parsing_error": None}


class FakeBackend:
    """Records calls; `handler(backend, base, text, attempt)` returns an
    envelope, an awaitable, or raises an exception."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []
        self.active = 0
        self.peak = 0

    async def ainvoke(self, *, cfg, system_text, user_text, schema,
                      prompt_base, effort=None, attempt=1):
        self.calls.append({"base": prompt_base, "system": system_text,
                           "user": user_text, "effort": effort,
                           "attempt": attempt})
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            r = self.handler(self, prompt_base, user_text, attempt)
            if hasattr(r, "__await__"):
                r = await r
            if isinstance(r, BaseException):
                raise r
            return r
        finally:
            self.active -= 1


def make_cfg(tmp_path, *, features="s2", n_prompts=3,
             prompt_text="task {i}\n", **over):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    work = odir / (".agent-gen" if features == "s2" else ".agent-triage")
    for d in (pdir, odir, work):
        d.mkdir(parents=True, exist_ok=True)
    for i in range(n_prompts):
        (pdir / f"p{i}.md").write_text(prompt_text.replace("{i}", str(i)))
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(SIMPLE_SCHEMA))
    cfg = R.CallConfig(
        features=features,
        role="gen" if features == "s2" else "triage",
        agent="gen" if features == "s2" else "triage",
        stage="s2_gen" if features == "s2" else "s1_triage",
        pdir=pdir, odir=odir, work=work, model="fake-model",
        effort="medium", schema_path=schema_path, schema=SIMPLE_SCHEMA,
        system_text="system prompt", timeout_raw="30m", timeout_s=30.0,
        tries=1, par=2, tokens_path=odir / "tokens.jsonl",
        preflight=False, preflight_cmd=None, limit=0, sleep_scale=0.0)
    return dataclasses.replace(cfg, **over)


def jobs_of(cfg):
    return [{"base": p.stem, "prompt": str(p)}
            for p in sorted(cfg.pdir.glob("*.md"))]


def jsonl(path):
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# --------------------------------------------------------------------------
# fan-out graph

def test_fanout_runs_prompts_with_par_bound_and_ledger(tmp_path):
    cfg = make_cfg(tmp_path, features="s2", n_prompts=4, par=2, tries=1)

    async def handler(be, base, text, attempt):
        await asyncio.sleep(0.05)
        return ok_envelope({"ok": True})

    be = FakeBackend(handler)
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))

    assert len(results) == 4 and all(r["ok"] for r in results)
    assert len(be.calls) == 4
    assert be.peak == 2, f"max_concurrency should cap at PAR=2, saw {be.peak}"
    for i in range(4):
        assert json.loads((cfg.odir / f"p{i}.json").read_text()) == {"ok": True}
    rows = jsonl(cfg.odir / "tokens.jsonl")
    assert len(rows) == 4
    for r in rows:
        assert r["stage"] == "s2_gen" and r["ok"] is True
        assert r["total_tokens"] == 8 and r["input_tokens"] == 5
        assert r["output_tokens"] == 3 and r["model"] == "fake-model"
    assert len((cfg.odir / ".calls").read_text().splitlines()) == 4
    # the checkpointer database is in the runtime state dir, not in the output
    # directory that closed.json hashes
    assert G.checkpoint_path(cfg.odir).is_file()
    assert str(G.checkpoint_path(cfg.odir)).startswith(os.environ["LANGORCH_STATE_DIR"])
    assert not (cfg.odir / ".langgraph").exists()
    c = json.loads((cfg.odir / "call" / "p0.json").read_text())
    assert c == {"effort": "medium", "try": 1, "seconds": c["seconds"],
                 "prompt_bytes": len("task 0\n"), "trimmed": 0,
                 "model": "fake-model"}
    assert not (cfg.odir / "failures.jsonl").exists()


def test_resume_skips_completed_and_reruns_invalid_output(tmp_path):
    cfg = make_cfg(tmp_path, features="s2", n_prompts=2, tries=1, par=1)
    (cfg.odir / "p0.json").write_text(json.dumps({"ok": True}))
    (cfg.odir / "p1.json").write_text("not json")  # corrupt: not a completed output

    be = FakeBackend(lambda b, base, text, attempt: ok_envelope({"ok": False}))
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))

    assert [c["base"] for c in be.calls] == ["p1"]
    assert json.loads((cfg.odir / "p1.json").read_text()) == {"ok": False}
    assert all(r["ok"] for r in results)
    assert json.loads((cfg.odir / "p0.json").read_text()) == {"ok": True}


def test_retry_connection_then_success_records_failure_and_gate(tmp_path):
    cfg = make_cfg(tmp_path, features="s1", n_prompts=1, tries=2, par=1)

    def handler(be, base, text, attempt):
        if attempt == 1:
            return ConnectionError("Connection reset by peer")
        return ok_envelope()

    be = FakeBackend(handler)
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is True
    assert len(be.calls) == 2
    assert (cfg.odir / "p0.json").is_file()
    fails = jsonl(cfg.odir / "failures.jsonl")
    assert len(fails) == 1 and fails[0]["kind"] == "connection"
    assert fails[0]["agent"] == "triage" and fails[0]["try"] == 1
    rows = jsonl(cfg.odir / "tokens.jsonl")
    assert [r["ok"] for r in rows] == [False, True]
    assert len((cfg.odir / ".calls").read_text().splitlines()) == 2
    gate_rows = jsonl(cfg.odir / "llm_gate.jsonl")
    assert gate_rows[0]["rc"] == "connection" and gate_rows[-1]["rc"] == "ok"
    assert not (cfg.odir / "LLM_HALT.json").exists()


def test_usage_limit_halts_round_and_writes_stop_and_halt(tmp_path):
    cfg = make_cfg(tmp_path, features="s1", n_prompts=1, tries=3, par=1)
    be = FakeBackend(lambda b, base, text, attempt:
                     RuntimeError("usage limit reached: purchase more credits"))
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is False and results[0]["kind"] == "usage_limit"
    assert len(be.calls) == 1, "a hard failure must not be retried"
    assert (cfg.odir / ".stop").is_file()
    assert (cfg.odir / "HALT.json").is_file()
    halt = json.loads((cfg.odir / "HALT.json").read_text())
    assert halt["kind"] == "usage_limit"
    fails = jsonl(cfg.odir / "failures.jsonl")
    assert [f["kind"] for f in fails] == ["usage_limit"]
    assert (cfg.odir / "p0.log").is_file()


def test_gate_refuses_calls_when_halt_file_present(tmp_path):
    cfg = make_cfg(tmp_path, n_prompts=2, tries=1, par=1)
    (cfg.odir / "LLM_HALT.json").write_text(json.dumps(
        {"at": "2026-01-01T00:00:00Z", "kind": "manual", "why": "test"}))
    be = FakeBackend(lambda b, base, text, attempt: ok_envelope())
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert be.calls == []
    assert all(r["kind"] == "gate" for r in results)
    assert not (cfg.odir / "p0.json").exists()


def test_s2_timeout_without_removable_section_still_walks_the_effort_ladder(tmp_path):
    cfg = make_cfg(tmp_path, features="s2", n_prompts=1,
                   prompt_text="a prompt with no trim sections at all\ndo the task\n",
                   tries=3, par=1, effort="xhigh")
    be = FakeBackend(lambda b, base, text, attempt: TimeoutError("timed out"))
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is False
    assert [c["effort"] for c in be.calls] == ["xhigh", "xhigh", "high"]
    # nothing could be stripped, so every try got the same prompt text
    assert len({c["user"] for c in be.calls}) == 1
    assert (cfg.odir / "p0.timeout_exhausted").is_file()


def test_schema_violation_is_bad_json_not_a_successful_answer(tmp_path):
    cfg = make_cfg(tmp_path, features="s2", n_prompts=1, tries=1, par=1)
    be = FakeBackend(lambda b, base, text, attempt: ok_envelope({"ok": "yes"}))
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is False and results[0]["kind"] == "bad_json"
    assert not (cfg.odir / "p0.json").exists()
    fails = jsonl(cfg.odir / "failures.jsonl")
    assert fails[0]["kind"] == "bad_json"
    assert "does not satisfy the schema" in fails[0]["error"]
    rows = jsonl(cfg.odir / "tokens.jsonl")
    assert rows[0]["ok"] is False
    ledger = jsonl(cfg.odir / "llm_gate.jsonl")
    assert ledger[0]["rc"] == "bad_json"
    assert not (cfg.odir / "LLM_HALT.json").exists()


def test_malformed_answer_prose_is_bad_json_not_usage_limit_or_halt(tmp_path):
    cfg = make_cfg(tmp_path, features="s1", n_prompts=1, tries=1, par=1)
    raw = AIMessage(content='{"ok": false, "note": "billing timeout connection"}')

    def handler(be, base, text, attempt):
        return {"raw": raw, "parsed": None, "parsing_error": ValueError("bad json")}

    be = FakeBackend(handler)
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is False and results[0]["kind"] == "bad_json"
    assert jsonl(cfg.odir / "failures.jsonl")[0]["kind"] == "bad_json"
    assert not (cfg.odir / ".stop").exists()
    assert not (cfg.odir / "LLM_HALT.json").exists()
    assert not (cfg.odir / "HALT.json").exists()


def test_explicit_refusal_blocks_and_content_policy_code_are_cyber_filter(tmp_path):
    cfg = make_cfg(tmp_path, features="s1", n_prompts=1, tries=1, par=1)
    raw = AIMessage(content=[{"type": "refusal", "refusal": "I cannot help with that"}])

    def handler(be, base, text, attempt):
        return {"raw": raw, "parsed": None,
                "parsing_error": ValueError("no structured response")}

    be = FakeBackend(handler)
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["kind"] == "cyber_filter"
    assert jsonl(cfg.odir / "failures.jsonl")[0]["kind"] == "cyber_filter"
    assert L.classify_text("error: content_policy_violation")[0] == "cyber_filter"


def test_provider_timeout_is_a_connection_problem_not_a_local_tmo_cut(tmp_path):
    class APITimeoutError(Exception):
        pass

    assert L.classify_exception(APITimeoutError("Request timed out."))[0] == "connection"
    assert L.classify_exception(TimeoutError("x"))[0] == "connection"
    cfg = make_cfg(tmp_path, features="s2", n_prompts=1, tries=2, par=1, effort="xhigh",
                   prompt_text="keep every section\n")
    calls = []

    def handler(be, base, text, attempt):
        calls.append(text)
        if attempt == 1:
            return APITimeoutError("Request timed out.")
        return ok_envelope({"ok": True})

    be = FakeBackend(handler)
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is True
    assert len(calls) == 2 and calls[0] == calls[1]
    assert not (cfg.odir / "p0.trim.md").exists()
    assert not (cfg.odir / "p0.timeout_exhausted").exists()
    assert jsonl(cfg.odir / "failures.jsonl")[0]["kind"] == "connection"


def test_s2_timeout_trims_then_lowers_effort_and_marks_exhausted(tmp_path):
    prompt = ("preamble\n<!--trim 1-->\n## optional context\n"
              "many junk words here\n## task\ndo the task\n")
    cfg = make_cfg(tmp_path, features="s2", n_prompts=1, prompt_text=prompt,
                   tries=3, par=1, effort="xhigh")
    be = FakeBackend(lambda b, base, text, attempt: TimeoutError("timed out"))
    results = asyncio.run(G.run_fanout(cfg, be, jobs_of(cfg)))
    assert results[0]["ok"] is False and results[0]["kind"] == "timeout"
    assert len(be.calls) == 3
    assert "optional context" in be.calls[0]["user"]
    assert "optional context" not in be.calls[1]["user"]
    assert "do the task" in be.calls[1]["user"]
    assert [c["effort"] for c in be.calls] == ["xhigh", "xhigh", "high"]
    assert "optional context" not in be.calls[2]["user"]
    assert (cfg.odir / "p0.trim.md").is_file()
    assert (cfg.odir / "p0.timeout_exhausted").is_file()
    fails = jsonl(cfg.odir / "failures.jsonl")
    assert [f["kind"] for f in fails] == ["timeout"] * 3
    assert json.loads((cfg.odir / "call" / "p0.json").read_text())["trimmed"] == 1
    assert json.loads((cfg.odir / "call" / "p0.json").read_text())["effort"] == "high"

    # a second run of the same output dir does not call the model again
    be2 = FakeBackend(lambda b, base, text, attempt: ok_envelope())
    results2 = asyncio.run(G.run_fanout(cfg, be2, jobs_of(cfg)))
    assert be2.calls == []
    assert results2[0]["kind"] == "timeout_exhausted"


def test_cyber_access_program_is_validated_and_forwarded(monkeypatch):
    monkeypatch.delenv("CYBER", raising=False)
    assert C.cyber_program() == ""
    monkeypatch.setenv("CYBER", "daybreak_blue")
    assert C.cyber_program() == "daybreak_blue"
    monkeypatch.setenv("CYBER", "daybreak_red")
    assert C.cyber_program() == "daybreak_red"
    monkeypatch.setenv("CYBER", "standard")
    assert C.cyber_program() == "standard"
    monkeypatch.setenv("CYBER", "not-a-program")
    with pytest.raises(SystemExit) as ei:
        C.cyber_program()
    assert "daybreak_blue" in str(ei.value)
    assert L.access_programs_extra("") is None
    assert L.access_programs_extra("daybreak_blue") == {
        "access_programs": {"cyber": "daybreak_blue"}}
    # ChatOpenAI receives the top-level extra_body field and becomes a
    # Responses-API call when a program is requested.
    import langchain_openai
    got = {}

    class FakeChat:
        def __init__(self, **kw):
            got.update(kw)

    monkeypatch.setattr(langchain_openai, "ChatOpenAI", FakeChat)
    b = L.OpenAIBackend(base_url="http://x/v1", api_key="local",
                        use_responses_api=True)
    b._chat_model(model="m", effort="low", timeout_s=30, cyber="daybreak_blue")
    assert got["extra_body"] == {"access_programs": {"cyber": "daybreak_blue"}}
    assert got["use_responses_api"] is True
    got.clear()
    b._chat_model(model="m", effort="low", timeout_s=30, cyber="")
    assert "extra_body" not in got
    # a Chat Completions-only client is upgraded to Responses for access_programs
    b2 = L.OpenAIBackend(base_url="http://x/v1", api_key="local",
                         use_responses_api=False)
    b2._chat_model(model="m", effort="low", timeout_s=30, cyber="standard")
    assert got["use_responses_api"] is True and got["extra_body"] == {
        "access_programs": {"cyber": "standard"}}


def test_failure_classification_of_provider_errors():
    rc, _ = L.classify_exception(RuntimeError(
        "ValueError: ResponseError(code='cyber_policy', message='Upstream reported a "
        "non-replayable failed completion.')"))
    assert rc == "cyber_filter"
    assert L.classify_exception(RuntimeError("Error code: 429 rate limit exceeded"))[0] == "connection"
    assert L.classify_exception(RuntimeError("usage limit reached"))[0] == "usage_limit"
    assert L.classify_exception(RuntimeError("Incorrect API key provided"))[0] == "auth"
    assert L.classify_exception(ConnectionError("Connection reset by peer"))[0] == "connection"
    assert L.classify_exception(RuntimeError("something odd"))[0] == "other"
    assert L.classify_text("flagged for possible cybersecurity risk")[0] == "cyber_filter"
    assert L.classify_text("error: content_policy_violation")[0] == "cyber_filter"
    assert L.classify_text("error: cyber_policy")[0] == "cyber_filter"


def test_preflight_and_tmo_environment_semantics(monkeypatch):
    monkeypatch.delenv("PREFLIGHT", raising=False)
    assert C.preflight_enabled() is True
    monkeypatch.setenv("PREFLIGHT", "")
    assert C.preflight_enabled() is True      # ${PREFLIGHT:-1} = 1
    monkeypatch.setenv("PREFLIGHT", "0")
    assert C.preflight_enabled() is False
    monkeypatch.setenv("PREFLIGHT", "true")
    assert C.preflight_enabled() is False     # only exact "1" enabled it
    assert C.parse_tmo("1d")[1] == 86400.0
    assert C.parse_tmo("0")[1] == 0.0
    assert C.parse_tmo("inf")[1] == 0.0


# --------------------------------------------------------------------------
# tracing

def test_langsmith_is_opt_in_and_off_without_key(monkeypatch):
    for k in ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2",
              "LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LANGSMITH_TRACING", "true")  # flag without a key: still off
    assert T.enabled() is False
    assert T.configure() == {"enabled": False}
    assert os.environ["LANGSMITH_TRACING"] == "false"
    with T.ltrace("x", metadata={"a": 1}) as run:
        assert run is None
    cfg = T.call_config("s1_triage", "p0", model="m", effort="medium",
                        odir="/tmp/out", role="triage",
                        extra={"agent": "triage", "attempt": 1, "obj": object()})
    assert cfg["run_name"] == "s1_triage/p0"
    assert "stage:s1_triage" in cfg["tags"] and "model:m" in cfg["tags"]
    assert cfg["metadata"]["stage"] == "s1_triage"
    assert "obj" not in cfg["metadata"]


def test_langsmith_enabled_when_flag_and_key(monkeypatch):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "test-key-not-real")
    monkeypatch.delenv("LANGSMITH_PROJECT", raising=False)
    monkeypatch.delenv("LANGCHAIN_PROJECT", raising=False)
    st = T.configure()
    assert st["enabled"] is True and st["project"] == "tobabz-knfsd"
    assert os.environ["LANGSMITH_TRACING"] == "true"


# --------------------------------------------------------------------------
# app entries (real preflight/stamp/prompt-composition code, fake model)

def test_s1_entry_preflight_stamp_and_agents(tmp_path, monkeypatch, capsys):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    pdir.mkdir()
    for i in range(2):
        (pdir / f"p{i}.md").write_text(f"task {i}\n")
    kroot = tmp_path / "linux-9"
    kroot.mkdir()
    monkeypatch.setenv("MODEL", "fake-model")
    monkeypatch.setenv("KERNEL_SRC", str(kroot))
    monkeypatch.setenv("PREFLIGHT", "1")
    monkeypatch.setenv("TRIES", "1")
    monkeypatch.setenv("PAR", "2")
    monkeypatch.setenv("TMO", "30s")
    monkeypatch.setenv("LABEL", "experiment")
    monkeypatch.setenv("CYBER", "daybreak_blue")
    monkeypatch.delenv("PREFLIGHT_CMD", raising=False)
    be = FakeBackend(lambda b, base, text, attempt:
                     ok_envelope({"file": "x", "scanned": [1, 2], "bundles": []}))
    rc = asyncio.run(A.run_codex_role("triage", pdir, odir, agent="triage",
                                      backend=be, sleep_scale=0.0))
    assert rc == 0
    assert sorted(c["base"] for c in be.calls) == ["p0", "p1"]
    assert (odir / "run.json").is_file()
    run_data = json.loads((odir / "run.json").read_text())
    assert run_data["model"] == "fake-model"
    assert run_data.get("cyber_access") == "daybreak_blue"
    assert (odir / ".agent-triage" / "AGENTS.md").is_file()
    assert (odir / ".agent-triage" / ".policy.md").is_file()
    assert (odir / "p0.json").is_file() and (odir / "p1.json").is_file()
    assert not (odir / "HALT.json").exists()
    # the system prompt really is the composed AGENTS.md text
    assert be.calls[0]["system"] == (odir / ".agent-triage" / "AGENTS.md").read_text()


def test_s1_entry_preflight_cmd_failure_halts(tmp_path, monkeypatch):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    pdir.mkdir()
    for i in range(2):
        (pdir / f"p{i}.md").write_text(f"task {i}\n")
    kroot = tmp_path / "linux-9"
    kroot.mkdir()
    monkeypatch.setenv("MODEL", "fake-model")
    monkeypatch.setenv("KERNEL_SRC", str(kroot))
    monkeypatch.setenv("PREFLIGHT", "1")
    monkeypatch.setenv("TRIES", "1")
    monkeypatch.setenv("PREFLIGHT_CMD", "false")
    be = FakeBackend(lambda b, base, text, attempt:
                     ok_envelope({"file": "x", "scanned": [1, 2], "bundles": []}))
    rc = asyncio.run(A.run_codex_role("triage", pdir, odir, agent="triage",
                                      backend=be, sleep_scale=0.0))
    assert rc == 3
    assert len(be.calls) == 1
    halt = json.loads((odir / "HALT.json").read_text())
    assert "preflight" in halt["why"]
    assert not (odir / "p1.json").exists()


def test_s1_entry_refuses_without_kernel_tree_unless_explicitly_allowed(tmp_path, monkeypatch):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    pdir.mkdir()
    (pdir / "t0.md").write_text("task\n")
    monkeypatch.setenv("MODEL", "fake-model")
    monkeypatch.setenv("KERNEL_SRC", str(tmp_path / "no-such-tree"))
    monkeypatch.delenv("LANGORCH_ALLOW_NO_KERNEL", raising=False)
    be = FakeBackend(lambda b, base, text, attempt:
                     ok_envelope({"file": "x", "scanned": [1, 2], "bundles": []}))
    rc = asyncio.run(A.run_codex_role("triage", pdir, odir, agent="triage",
                                      backend=be, sleep_scale=0.0))
    assert rc == 1 and be.calls == []
    monkeypatch.setenv("LANGORCH_ALLOW_NO_KERNEL", "1")
    monkeypatch.setenv("TRIES", "1")
    rc = asyncio.run(A.run_codex_role("triage", pdir, odir, agent="triage",
                                      backend=be, sleep_scale=0.0))
    assert rc == 0 and len(be.calls) == 1


def test_s2_entry_preflight_halts_on_first_machine_error(tmp_path, monkeypatch):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    pdir.mkdir()
    for i in range(3):
        (pdir / f"p{i}.md").write_text(f"task {i}\n")
    agents = tmp_path / "AGENTS.md"
    agents.write_text("you are gen\n")
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps(SIMPLE_SCHEMA))
    monkeypatch.setenv("MODEL", "fake-model")
    monkeypatch.setenv("AGENTS_MD", str(agents))
    monkeypatch.setenv("SCHEMA", str(schema))
    monkeypatch.setenv("TRIES", "1")
    monkeypatch.setenv("PREFLIGHT", "1")
    monkeypatch.delenv("PREFLIGHT_CMD", raising=False)
    be = FakeBackend(lambda b, base, text, attempt:
                     RuntimeError("connection refused by peer"))
    rc = asyncio.run(A.run_gen(pdir, odir, backend=be, sleep_scale=0.0))
    assert rc == 3
    assert len(be.calls) == 1
    assert (odir / ".agent" / "AGENTS.md").read_text() == "you are gen\n"
    halt = json.loads((odir / "HALT.json").read_text())
    assert "preflight" in halt["why"] and "p0" in halt["why"]
    assert not (odir / "p1.json").exists()


def test_s2_entry_preflight_cmd_failure_halts(tmp_path, monkeypatch):
    pdir = tmp_path / "prompts"
    odir = tmp_path / "out"
    pdir.mkdir()
    for i in range(2):
        (pdir / f"p{i}.md").write_text(f"task {i}\n")
    agents = tmp_path / "AGENTS.md"
    agents.write_text("you are gen\n")
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps(SIMPLE_SCHEMA))
    monkeypatch.setenv("MODEL", "fake-model")
    monkeypatch.setenv("AGENTS_MD", str(agents))
    monkeypatch.setenv("SCHEMA", str(schema))
    monkeypatch.setenv("TRIES", "1")
    monkeypatch.setenv("PREFLIGHT", "1")
    monkeypatch.setenv("PREFLIGHT_CMD", "false")
    be = FakeBackend(lambda b, base, text, attempt: ok_envelope())
    rc = asyncio.run(A.run_gen(pdir, odir, backend=be, sleep_scale=0.0))
    assert rc == 3
    assert len(be.calls) == 1
    halt = json.loads((odir / "HALT.json").read_text())
    assert "machine error" in halt["why"]


# --------------------------------------------------------------------------
# round-level LangGraph

class FakeRun:
    SELECT = "fs/nfsd/nfs3xdr.c"
    RUNS = pathlib.Path("/tmp/does-not-matter")

    def __init__(self, fail_step=None, done=()):
        self.events = []
        self.fail_step = fail_step
        self.done = set(done)
        self.prepared = False

    def s0_ready(self):
        return None

    def resolve_round(self):
        self.prepared = True
        return pathlib.Path("/tmp/round-1")

    def state(self, rd):
        return {"round": 1}

    def log(self, rd, msg):
        self.events.append(("log", msg))

    def closed_drift(self, rd):
        return None

    def is_done(self, rd, step):
        return step in self.done

    def _stage(self, name, rd):
        self.events.append(name)
        return name != self.fail_step

    def run_s1(self, rd):
        return self._stage("s1", rd)

    def run_s2(self, rd):
        return self._stage("s2", rd)

    def run_s3(self, rd):
        return self._stage("s3", rd)

    def run_s4(self, rd):
        return self._stage("s4", rd)

    def run_diag(self, rd):
        return self._stage("diag", rd)

    def run_rederive(self, rd):
        return self._stage("rederive", rd)

    def write_result(self, rd):
        self.events.append("result")

    def mark(self, rd, step, **extra):
        self.events.append("mark")

    def now(self):
        return "now"

    def freeze(self, rd):
        self.events.append("freeze")

    def check_rounds(self):
        return 0


def run_graph(F):
    import run_graph as RG

    app = RG.build_round_graph(F, checkpointer=None)
    return asyncio.run(app.ainvoke({"rc": 0, "failed": False}))


def test_round_graph_runs_steps_in_order_and_finalizes():
    F = FakeRun()
    out = run_graph(F)
    assert out["rc"] == 0
    stages = [e for e in F.events if isinstance(e, str)]
    assert stages == ["s1", "s2", "s3", "s4", "diag", "rederive",
                      "result", "mark", "freeze"]


def test_round_graph_skips_done_steps():
    F = FakeRun(done=("s1", "s2"))
    out = run_graph(F)
    assert out["rc"] == 0
    stages = [e for e in F.events if isinstance(e, str)]
    assert stages == ["s3", "s4", "diag", "rederive", "result", "mark", "freeze"]
    assert any(isinstance(e, tuple) and "already done" in e[1] for e in F.events)


def test_round_graph_failing_step_writes_result_and_exits_nonzero():
    F = FakeRun(fail_step="s3")
    out = run_graph(F)
    assert out["rc"] == 1
    stages = [e for e in F.events if isinstance(e, str)]
    assert stages == ["s1", "s2", "s3", "result"]
    assert any(isinstance(e, tuple) and "it stopped at s3" in e[1] for e in F.events)


def test_round_graph_refuses_without_selector(monkeypatch):
    monkeypatch.delenv("SELECT_ALL", raising=False)
    F = FakeRun()
    F.SELECT = "-"
    out = run_graph(F)
    assert out["rc"] == 2
    assert not F.prepared
    assert not [e for e in F.events if isinstance(e, str)]


def test_round_graph_preserves_s0_ready_system_exit_codes():
    class R0(FakeRun):
        def s0_ready(self):
            raise SystemExit(0)

    class R3(FakeRun):
        def s0_ready(self):
            raise SystemExit(3)

    out0 = run_graph(R0())
    assert out0["rc"] == 0
    out3 = run_graph(R3())
    assert out3["rc"] == 3


# --------------------------------------------------------------------------
# shim / CLI wiring

def test_run_codex_shim_requires_model(tmp_path):
    env = dict(os.environ)
    env.pop("MODEL", None)
    env["LANG_PYTHON"] = sys.executable
    r = subprocess.run(
        ["bash", str(ROOT / "1_LLM_With_Static_Analyzer" / "bin" / "run_codex.sh"),
         "triage", str(tmp_path / "p"), str(tmp_path / "o")],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    assert r.returncode != 0
    assert "MODEL is missing" in (r.stderr + r.stdout)


def test_run_gen_shim_requires_model(tmp_path):
    env = dict(os.environ)
    env.pop("MODEL", None)
    env["LANG_PYTHON"] = sys.executable
    r = subprocess.run(
        ["bash", str(ROOT / "2_LLM_Harness_Seed_Generator" / "bin" / "run_gen.sh"),
         str(tmp_path / "p"), str(tmp_path / "o")],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    assert r.returncode != 0
    assert "MODEL is missing" in (r.stderr + r.stdout)


def test_module_help_and_tracing_status():
    r = subprocess.run([sys.executable, "-m", "langorch", "--help"], cwd=str(ROOT),
                       capture_output=True, text=True,
                       env=dict(os.environ, PYTHONPATH=str(ROOT)))
    assert r.returncode == 0 and "codex" in r.stdout
    r2 = subprocess.run([sys.executable, "-m", "langorch", "tracing-status"],
                        cwd=str(ROOT), capture_output=True, text=True,
                        env={k: v for k, v in os.environ.items()
                             if not k.startswith(("LANGSMITH_", "LANGCHAIN_"))}
                        | {"PYTHONPATH": str(ROOT)})
    assert r2.returncode == 0
    assert json.loads(r2.stdout)["langsmith"]["enabled"] is False


# --------------------------------------------------------------------------
# opt-in real gateway integration test: LANGS_IT=1 pytest -q

@pytest.mark.skipif(os.environ.get("LANGS_IT") != "1",
                    reason="set LANGS_IT=1 to call the local OpenAI-compatible gateway")
def test_real_langchain_structured_output_call(tmp_path):
    cfg = make_cfg(tmp_path, features="s1", n_prompts=0,
                   model=os.environ.get("LANGS_IT_MODEL", "gpt-6.3-astra"),
                   effort="low", timeout_s=120.0)
    backend = L.OpenAIBackend()
    res = asyncio.run(backend.ainvoke(
        cfg=cfg, system_text="Reply with the JSON object only.",
        user_text="Return ok=true.", schema=cfg.schema,
        prompt_base="it", effort="low", attempt=1))
    assert res["parsing_error"] is None
    assert res["parsed"] == {"ok": True}
    assert L.usage_of(res["raw"])["total_tokens"] > 0


@pytest.mark.skipif(os.environ.get("LANGS_IT") != "1",
                    reason="set LANGS_IT=1 to call the local OpenAI-compatible gateway")
def test_real_gateway_accepts_existing_schema_shape(tmp_path):
    """The real repo schema (strict json_schema) is accepted by the gateway."""
    schema = json.loads((C.S1 / "schemas" / "relocate.json").read_text())
    backend = L.OpenAIBackend()
    cfg = types.SimpleNamespace(model=os.environ.get("LANGS_IT_MODEL", "gpt-6.3-astra"),
                                timeout_s=120.0, stage="it_relocate",
                                role="relocate", agent="relocate", odir=tmp_path)
    res = asyncio.run(backend.ainvoke(
        cfg=cfg, system_text="Answer with the JSON object only.",
        user_text=("Return a JSON object: cand_id='c1', answer='keep', "
                   "location={file:'a.c', fn:'f', line:1}, why='test'."),
        schema=schema, prompt_base="relocate", effort="low", attempt=1))
    assert res["parsing_error"] is None and isinstance(res["parsed"], dict)
    assert res["parsed"].get("cand_id") == "c1"


# --------------------------------------------------------------------------
# read-only kernel lookup tools (the LangChain counterpart of codex --add-dir)

def test_kernel_lookup_tools_are_read_only_and_confined(tmp_path):
    root = tmp_path / "linux-9"
    (root / "fs/nfsd").mkdir(parents=True)
    (root / "fs/nfsd/nfs4state.c").write_text("line one\n\tint foo(void);\n")
    outside = tmp_path / "secret.txt"
    outside.write_text("secret\n")

    tools = L.make_kernel_tools(str(root))
    by: dict[str, BaseTool] = {t.name: t for t in tools}
    assert set(by) == {"read_kernel_file", "grep_kernel", "list_kernel_dir"}

    out = by["read_kernel_file"].invoke(
        {"path": "fs/nfsd/nfs4state.c", "start_line": 2, "end_line": 2})
    assert out == "0002| \tint foo(void);"
    # symlinks pointing outside the tree are refused
    (root / "fs/escape.c").symlink_to(outside)
    assert "ERROR" in by["read_kernel_file"].invoke({"path": "fs/escape.c"})
    # past the end of the file: a message, not a crash; huge windows refused
    assert "no lines" in by["read_kernel_file"].invoke(
        {"path": "fs/nfsd/nfs4state.c", "start_line": 9})
    (root / "fs/many.c").write_text("".join(f"line {i}\n" for i in range(1, 2002)))
    assert "ERROR" in by["read_kernel_file"].invoke(
        {"path": "fs/many.c", "start_line": 1, "end_line": 2001})
    assert "ERROR" in by["read_kernel_file"].invoke({"path": "fs/many.c"})
    assert "0002|" in by["read_kernel_file"].invoke(
        {"path": "fs/many.c", "start_line": 1, "end_line": 2000})
    # the tree name prefix is accepted as a relative path too
    assert "line one" in by["read_kernel_file"].invoke(
        {"path": "linux-9/fs/nfsd/nfs4state.c"})
    # nothing outside the root, no traversal
    assert "ERROR" in by["read_kernel_file"].invoke({"path": "../secret.txt"})
    assert "ERROR" in by["read_kernel_file"].invoke({"path": str(outside)})
    assert "ERROR" in by["list_kernel_dir"].invoke({"path": ".."})
    assert "ERROR" in by["grep_kernel"].invoke({"pattern": "secret", "path": ".."})

    g = by["grep_kernel"].invoke({"pattern": "int foo", "path": "fs"})
    assert "fs/nfsd/nfs4state.c:2:" in g
    assert by["grep_kernel"].invoke({"pattern": "zzz_no_match"}).strip() == "(no matches)"
    bad = by["grep_kernel"].invoke({"pattern": "[", "path": "fs"})
    assert bad.startswith("ERROR: grep failed")
    assert "fs/" in by["list_kernel_dir"].invoke({})
    # the tool description tells the model where the read-only tree is
    assert str(root.resolve()) in by["read_kernel_file"].description


@pytest.mark.skipif(os.environ.get("LANGS_IT") != "1",
                    reason="set LANGS_IT=1 to call the local OpenAI-compatible gateway")
def test_real_lookup_tool_agent_call(tmp_path):
    root = tmp_path / "linux-9"
    (root / "fs").mkdir(parents=True)
    (root / "fs/probe.c").write_text("int probe_value(void) { return 7; }\n")
    cfg = make_cfg(tmp_path, features="s1", n_prompts=0,
                   model=os.environ.get("LANGS_IT_MODEL", "gpt-6.3-astra"),
                   effort="low", timeout_s=150.0, tools_root=str(root))
    backend = L.OpenAIBackend()
    res = asyncio.run(backend.ainvoke(
        cfg=cfg,
        system_text="Use the lookup tool to read the kernel tree when needed; "
                    "answer with the structured JSON object only.",
        user_text="Read fs/probe.c with the lookup tool, then return ok=true.",
        schema=cfg.schema, prompt_base="lookup", effort="low", attempt=1))
    assert res["parsing_error"] is None
    assert res["parsed"] == {"ok": True}
    assert isinstance(res.get("usage"), dict) and res["usage"]["total_tokens"] > 0
    # the model really went through the read-only lookup tool
    assert res.get("lookups", {}).get("read_kernel_file", 0) >= 1


@pytest.mark.skipif(os.environ.get("LANGS_IT") != "1",
                    reason="set LANGS_IT=1 to call the local OpenAI-compatible gateway")
def test_real_tool_agent_accepts_existing_schema_without_title(tmp_path):
    """ToolStrategy path with a real repo schema (no top-level `title`)."""
    schema = json.loads((C.S1 / "schemas" / "relocate.json").read_text())
    root = tmp_path / "linux-9"
    root.mkdir()
    backend = L.OpenAIBackend()
    cfg = types.SimpleNamespace(model=os.environ.get("LANGS_IT_MODEL", "gpt-6.3-astra"),
                                effort="low", timeout_s=150.0, stage="it_relocate_agent",
                                role="relocate", agent="relocate", odir=tmp_path,
                                tools_root=str(root))
    res = asyncio.run(backend.ainvoke(
        cfg=cfg, system_text="Use the lookup tool if needed. "
                             "Answer with the structured JSON object only.",
        user_text="Return a JSON object: cand_id='c1', answer='keep', "
                  "location={file:'a.c', line:1, quote:'q'}, why='test'.",
        schema=schema, prompt_base="relocate_agent", effort="low", attempt=1))
    assert res["parsing_error"] is None and isinstance(res["parsed"], dict)
    assert res["parsed"].get("cand_id") == "c1"
    assert res["usage"]["total_tokens"] > 0
