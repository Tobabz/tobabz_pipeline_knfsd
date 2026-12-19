"""LangGraph orchestration of the per-prompt call fan-out.

The graph is a small map-reduce:

  plan ──(Send per pending prompt)──> call_one ──> reduce
     └──────────────────────────────────────────────> reduce

* `plan` filters the prompt list down to the outputs that are not on disk
  yet (the file-based resume semantics of the old loops).
* Each `call_one` branch receives one prompt through a LangGraph `Send` and
  runs `runner.call_one_job` (retries, gate, ledger, failure rows).
* `reduce` merges the result rows (reducer: list concatenation).
* Concurrency is bounded by LangGraph's `max_concurrency` (`PAR`).
* The graph is compiled with `AsyncSqliteSaver` under
  `<out_dir>/.langgraph/prompts.sqlite3`, so a run's node states are
  persisted; resumption itself still keys on the answer files, exactly like
  before.  The directory is hidden and does not collide with the verifiers'
  `*.json` / `*.md` scans.
"""
from __future__ import annotations

import operator
import pathlib
import uuid
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from . import runner as R


class FanState(TypedDict, total=False):
    jobs: list[dict]
    pending: list[dict]
    results: Annotated[list[dict], operator.add]


def checkpoint_path(odir: pathlib.Path) -> pathlib.Path:
    d = pathlib.Path(odir) / ".langgraph"
    d.mkdir(parents=True, exist_ok=True)
    return d / "prompts.sqlite3"


def build_fanout_graph(cfg: R.CallConfig, backend):
    """Uncompiled StateGraph for one prompt fan-out."""

    async def plan(state: FanState) -> dict:
        jobs = list(state.get("jobs") or [])
        pending = [j for j in jobs
                   if not R.output_ok(cfg.odir / f"{j['base']}.json")]
        return {"pending": pending}

    def fan(state: FanState):
        sends = [Send("call_one", {"job": j}) for j in (state.get("pending") or [])]
        return sends if sends else "reduce"

    async def call_one(payload: dict) -> dict:
        job = payload["job"]
        res = await R.call_one_job(cfg, backend, job)
        return {"results": [res]}

    async def reduce(state: FanState) -> dict:
        return {}

    g = StateGraph(FanState)
    g.add_node("plan", plan)
    g.add_node("call_one", call_one)
    g.add_node("reduce", reduce)
    g.add_edge(START, "plan")
    g.add_conditional_edges("plan", fan, ["call_one", "reduce"])
    g.add_edge("call_one", "reduce")
    g.add_edge("reduce", END)
    return g


async def run_fanout(cfg: R.CallConfig, backend, jobs: list[dict]) -> list[dict]:
    """Compile the fan-out graph with an async SQLite checkpointer and run it."""
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    ckpt = checkpoint_path(cfg.odir)
    graph = build_fanout_graph(cfg, backend)
    async with AsyncSqliteSaver.from_conn_string(str(ckpt)) as saver:
        app = graph.compile(checkpointer=saver)
        config = {
            "configurable": {
                "thread_id": f"{cfg.stage}-{uuid.uuid4().hex[:12]}",
            },
            "max_concurrency": max(1, int(cfg.par or 1)),
        }
        out = await app.ainvoke({"jobs": list(jobs), "results": []}, config=config)
    return list(out.get("results") or [])
