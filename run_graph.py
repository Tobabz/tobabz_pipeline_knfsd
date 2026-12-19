#!/usr/bin/env python3
"""Round-level LangGraph orchestrator: S1 -> S2 -> S3 -> S4 -> diag -> rederive.

`run.py` drives the same round as a plain Python loop.  This entry point
wraps those stage functions in a LangGraph `StateGraph` so the whole round is
also a graph:

  prepare -> s1 -> s2 -> s3 -> s4 -> diag -> rederive -> finish_ok
                 (a failing step goes to finish_fail, which writes the
                  partial RESULT.md and exits non-zero, like run.py)

* Every node calls the same function from `run.py` (`run_s1`, `run_s2`, ...)
  - no stage logic is duplicated.
* Resume is unchanged: a step already in `round.json` (`is_done`) is skipped,
  and an interrupted round is picked up again by the next run.
* `closed.json` drift is checked before a closed round is re-opened, exactly
  as in `run.py`.
* A SQLite checkpointer (`LANGORCH_STATE_DIR`, else
  `<RUNS_DIR or runs>/.langgraph/rounds.sqlite3`) records the graph's node
  states.  It lives outside the round directory, so the closed-round hash
  manifest is not affected.

Usage (same environment variables as run.py):

  SELECT=fs/nfsd/nfs3xdr.c,fs/nfsd/nfs3proc.c python run_graph.py
  SELECT_ALL=1 python run_graph.py
  python run_graph.py --check
"""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import os
import pathlib
import sys
import time
from typing import Any, TypedDict

ROOT = pathlib.Path(__file__).resolve().parent


def load_run_module():
    spec = importlib.util.spec_from_file_location("tobabz_pipeline_run", ROOT / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RoundState(TypedDict, total=False):
    rd: str
    rc: int
    failed: bool
    failed_step: str


def build_round_graph(R: Any, checkpointer: Any = None):
    """Build (and compile) the round graph around the run.py module `R`."""
    from langgraph.graph import END, START, StateGraph
    from langorch import tracing as T

    try:
        from langchain_core.runnables import RunnableConfig  # noqa: F401
    except Exception:  # pragma: no cover - langgraph pulls it in anyway
        pass

    async def prepare(state: RoundState) -> dict:
        if getattr(R, "SELECT", "-") == "-" and not os.environ.get("SELECT_ALL"):
            print("!! SELECT is empty - the round is not started.\n"
                  "   The whole S0 scope is tens of thousands of xhigh hunt calls. "
                  "Give the files to look at:\n"
                  "     SELECT=fs/nfsd/nfs3xdr.c,fs/nfsd/nfs3proc.c python3 run.py\n"
                  "   if the whole sweep is really wanted, pass SELECT_ALL=1 as well")
            return {"rc": 2, "failed": True}
        try:
            await asyncio.to_thread(R.s0_ready)
        except SystemExit as e:
            # Mirror an uncaught SystemExit from run.py: None/0 exits 0 without
            # printing, a string prints to stderr and exits 1, an int keeps
            # that code.  failed=True routes the graph to END (there is no rd).
            code = e.code
            if code is None or code == 0:
                return {"rc": 0, "failed": True}
            if isinstance(code, int):
                return {"rc": code, "failed": True}
            print(str(code), file=sys.stderr)
            return {"rc": 1, "failed": True}
        rd = await asyncio.to_thread(R.resolve_round)
        try:
            os.environ.setdefault("CID_PREFIX", f"r{R.state(rd)['round']}-")
        except Exception:
            pass
        R.log(rd, f"=== round {R.state(rd)['round']} ===")
        with T.ltrace("round.prepare", metadata={"stage": "prepare", "round": str(rd)}):
            _dr = await asyncio.to_thread(R.closed_drift, rd)
        if _dr is not None:
            _nd = len(_dr["added"]) + len(_dr["removed"]) + len(_dr["changed"])
            rnum = R.state(rd)["round"]
            print(f"!! round {rnum} was closed at {_dr['closed_at']} "
                  f"(output changes {_nd})")
            if _nd:
                for _k in ("changed", "added", "removed"):
                    if _dr[_k]:
                        print(f"   {_k}: {len(_dr[_k])} for example: {_dr[_k][:3]}")
                print("   the output of a closed round changed - RESULT would mix two "
                      "different points in time")
            print("   to run a new round, the next number has to appear in runs/. "
                  "To open this round again, remove closed.json (the record is lost)")
            return {"rd": str(rd), "rc": 1, "failed": True}
        return {"rd": str(rd), "rc": 0, "failed": False}

    def _step_node(name: str, fn):
        async def node(state: RoundState) -> dict:
            rd = pathlib.Path(state["rd"])
            with T.ltrace(f"round.{name}", metadata={"stage": name, "round": str(rd)}):
                if await asyncio.to_thread(R.is_done, rd, name):
                    R.log(rd, f"{name} is already done - skipping it")
                    return {}
                ok = await asyncio.to_thread(fn, rd)
                if not ok:
                    R.log(rd, f"it stopped at {name}. Running the same command again "
                              f"carries it on")
                    return {"failed": True, "failed_step": name}
                return {}
        return node

    async def finish_fail(state: RoundState) -> dict:
        rd = pathlib.Path(state["rd"])
        with T.ltrace("round.result", metadata={"stage": "result", "round": str(rd),
                                               "failed_step": state.get("failed_step", "")}):
            await asyncio.to_thread(R.write_result, rd)
        return {"rc": int(state.get("rc") or 1) or 1}

    async def finish_ok(state: RoundState) -> dict:
        rd = pathlib.Path(state["rd"])
        with T.ltrace("round.result", metadata={"stage": "result", "round": str(rd)}):
            await asyncio.to_thread(R.write_result, rd)
            await asyncio.to_thread(R.mark, rd, "result", state="done", finished=R.now())
            R.log(rd, f"round {R.state(rd)['round']} done")
            await asyncio.to_thread(R.freeze, rd)
        return {"rc": 0}

    steps = [("s1", R.run_s1), ("s2", R.run_s2), ("s3", R.run_s3),
             ("s4", R.run_s4), ("diag", R.run_diag), ("rederive", R.run_rederive)]

    g = StateGraph(RoundState)
    g.add_node("prepare", prepare)
    for name, fn in steps:
        g.add_node(name, _step_node(name, fn))
    g.add_node("finish_fail", finish_fail)
    g.add_node("finish_ok", finish_ok)

    g.add_edge(START, "prepare")

    def route_prepare(state: RoundState) -> str:
        return END if state.get("failed") else "s1"

    g.add_conditional_edges("prepare", route_prepare, {"s1": "s1", END: END})

    for i, (name, _fn) in enumerate(steps):
        nxt = steps[i + 1][0] if i + 1 < len(steps) else "finish_ok"

        def route_step(state: RoundState, _nxt: str = nxt) -> str:
            return "finish_fail" if state.get("failed") else _nxt

        g.add_conditional_edges(name, route_step,
                                {"finish_fail": "finish_fail", nxt: nxt})

    g.add_edge("finish_fail", END)
    g.add_edge("finish_ok", END)
    return g.compile(checkpointer=checkpointer)


async def _run_round(R: Any) -> int:
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
    from langorch import config as C

    ckpt_dir = C.state_dir()
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(str(ckpt_dir / "rounds.sqlite3")) as saver:
        app = build_round_graph(R, checkpointer=saver)
        out = await app.ainvoke(
            {"rc": 0, "failed": False},
            config={"configurable": {"thread_id": f"round-graph-{time.time_ns()}"},
                    "max_concurrency": 1})
        return int(out.get("rc", 1))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true",
                    help="check the closed rounds (same as run.py --check)")
    args = ap.parse_args(argv)
    R = load_run_module()
    if args.check:
        return R.check_rounds()
    from langorch import tracing as T

    T.configure()
    try:
        return asyncio.run(_run_round(R))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
