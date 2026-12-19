"""Opt-in LangSmith tracing.

Tracing is enabled only when BOTH a tracing flag and an API key are set:

  LANGSMITH_TRACING=true   (or the legacy LANGCHAIN_TRACING_V2=true)
  LANGSMITH_API_KEY=...    (or the legacy LANGCHAIN_API_KEY)

Optional: LANGSMITH_PROJECT (default `tobabz-knfsd`), LANGSMITH_ENDPOINT
(defaults to the LangSmith library default; the legacy LANGCHAIN_PROJECT /
LANGCHAIN_ENDPOINT names are read as fallbacks).

Without a key `configure()` forces both tracing flags off, so a half-set
environment cannot make LangChain/LangSmith attempt a network export.  In
that state `ltrace()` is a no-op context manager and `call_config()` just
returns plain run metadata.  No secrets are ever put in metadata or tags.
"""
from __future__ import annotations

import contextlib
import os

TRUTHY = {"1", "true", "yes", "on"}
DEFAULT_PROJECT = "tobabz-knfsd"


def _truthy(v: str | None) -> bool:
    return str(v or "").strip().lower() in TRUTHY


def enabled() -> bool:
    on = _truthy(os.environ.get("LANGSMITH_TRACING")) \
        or _truthy(os.environ.get("LANGCHAIN_TRACING_V2"))
    key = (os.environ.get("LANGSMITH_API_KEY")
           or os.environ.get("LANGCHAIN_API_KEY") or "").strip()
    return bool(on and key)


def configure() -> dict:
    """Normalise the environment LangChain reads.  Returns status (no secrets)."""
    if not enabled():
        os.environ["LANGSMITH_TRACING"] = "false"
        os.environ["LANGCHAIN_TRACING_V2"] = "false"
        return {"enabled": False}
    os.environ["LANGSMITH_TRACING"] = "true"
    if not os.environ.get("LANGSMITH_PROJECT"):
        os.environ["LANGSMITH_PROJECT"] = \
            os.environ.get("LANGCHAIN_PROJECT") or DEFAULT_PROJECT
    if not os.environ.get("LANGSMITH_ENDPOINT") and os.environ.get("LANGCHAIN_ENDPOINT"):
        os.environ["LANGSMITH_ENDPOINT"] = os.environ["LANGCHAIN_ENDPOINT"]
    return {
        "enabled": True,
        "project": os.environ.get("LANGSMITH_PROJECT", ""),
        "endpoint": os.environ.get("LANGSMITH_ENDPOINT", ""),
    }


def call_config(stage: str, prompt: str, *, model: str, effort: str,
                odir, role: str, extra: dict | None = None) -> dict:
    """Runnable config: run_name/tags/metadata for one model invocation."""
    md = {
        "stage": str(stage),
        "role": str(role),
        "prompt": str(prompt),
        "model": str(model),
        "effort": str(effort),
        "out_dir": str(odir),
    }
    for k, v in (extra or {}).items():
        if isinstance(v, (str, int, float, bool)):
            md[str(k)] = v
    return {
        "run_name": f"{stage}/{prompt}",
        "tags": [f"stage:{stage}", f"role:{role}", f"model:{model}"],
        "metadata": md,
    }


@contextlib.contextmanager
def ltrace(name: str, *, run_type: str = "chain",
           metadata: dict | None = None, tags: list[str] | None = None):
    """Span for a non-model step; yields None when tracing is off."""
    if not enabled():
        yield None
        return
    from langsmith import trace

    md = {str(k): v for k, v in (metadata or {}).items()
          if isinstance(v, (str, int, float, bool))}
    with trace(name=name, run_type=run_type, metadata=md,
               tags=[str(t) for t in (tags or [])]) as run:
        yield run
