"""LangChain / LangGraph / LangSmith runtime for the pipeline's LLM calls.

The two shell entry points that used to call the `codex` CLI
(`1_LLM_With_Static_Analyzer/bin/run_codex.sh` and
`2_LLM_Harness_Seed_Generator/bin/run_gen.sh`) are thin shims that exec this
package:

  python -m langorch codex <role> <prompt_dir> <out_dir> [agent] [limit]
  python -m langorch gen   <prompt_dir> <out_dir>

Everything that only touches files - prompt building, verification, the pool,
the lab stages - stays where it was.  This package replaces the transport
(LangChain `ChatOpenAI` structured output), the per-prompt call orchestration
(LangGraph `StateGraph` map-reduce fan-out) and adds opt-in tracing
(LangSmith).  The on-disk contracts of the old scripts (`run.json`,
`tokens.jsonl`, `failures.jsonl`, `.calls`, `.stop`, `HALT.json`,
`call/<base>.json`, `<base>.log`, `<base>.json`) are kept, and so are the
LLM gate and retry semantics.
"""

__all__ = ["config", "tracing", "llm", "runner", "graph", "app", "cli"]
__version__ = "0.1.0"
