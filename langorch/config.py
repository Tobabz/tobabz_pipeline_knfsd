"""Environment and path configuration shared by the LangChain runtime.

The names of the settings are the ones the old shell wrappers read (`MODEL`,
`EFFORT`, `TMO`, `TRIES`, `PAR`, `TOKENS`, `LABEL`, `PREFLIGHT`,
`PREFLIGHT_CMD`, `SCHEMA`, `AGENTS_MD`, `STAGE`, `CYBER`), plus the
OpenAI-compatible endpoint and LangSmith settings documented in README.md.
"""
from __future__ import annotations

import os
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
S1 = ROOT / "1_LLM_With_Static_Analyzer"
S2 = ROOT / "2_LLM_Harness_Seed_Generator"
BIN = ROOT / "bin"

# OpenAI-compatible gateway used when OPENAI_BASE_URL / LANGORCH_BASE_URL is
# not set.  It is the local proxy the codex CLI was configured against and it
# accepts any bearer token, hence the dummy default key.
DEFAULT_BASE_URL = "http://127.0.0.1:10100/v1"
DEFAULT_API_KEY = "local"

# Per-role reasoning effort of the S1 entry point (fixed, as in the old
# run_codex.sh; the `EFFORT` env var only drives the S2 generation entry).
ROLE_EFFORTS = {
    "triage": "medium",
    "hunt": "xhigh",
    "form": "medium",
    "relocate": "xhigh",
}
DEFAULT_GEN_EFFORT = "medium"

# The effort ladder the S2 entry walks down after repeated cuts.
EFFORT_LADDER = {"xhigh": "high", "high": "medium", "medium": "low"}

# Values the codex CLI accepted for --cyber-access-program.  The same value is
# sent as the Responses API top-level `access_programs: {"cyber": value}`.
CYBER_PROGRAMS = ("standard", "daybreak_blue", "daybreak_red")


def cyber_program() -> str:
    """The CYBER access program to request, or '' when CYBER is not set."""
    v = (os.environ.get("CYBER") or "").strip()
    if not v:
        return ""
    if v not in CYBER_PROGRAMS:
        raise SystemExit(
            f"CYBER={v!r} is not a cyber access program; use one of "
            f"{', '.join(CYBER_PROGRAMS)} (same values as codex --cyber-access-program)")
    return v


def env_flag(name: str, default: bool = True) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() not in ("0", "false", "no", "off", "")


def require_model() -> str:
    m = (os.environ.get("MODEL") or "").strip()
    if not m:
        raise SystemExit(
            "MODEL is missing - give the model to use "
            "(for example MODEL=gpt-6.3-astra)")
    return m


def parse_tmo(value: str | None, default: str = "30m") -> tuple[str, float]:
    """Return (raw setting, seconds) for values such as `30m`, `90s`, `1800`.

    0, inf and none mean no TMO cut (GNU timeout's `timeout 0` behaviour).
    """
    raw = (value or default).strip()
    low = raw.lower()
    if low in ("0", "inf", "infinity", "none", "off", ""):
        return raw or "0", 0.0
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhdSMHD]?)", raw)
    if not m:
        raise SystemExit(f"TMO={raw!r} is not a duration like 30m, 90s, 1800 or 1d")
    n = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    return raw, n * {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]


def preflight_enabled() -> bool:
    """The old wrapper's `[ "${PREFLIGHT:-1}" = 1 ]`: unset/empty -> on, only 1 -> on."""
    v = os.environ.get("PREFLIGHT")
    if v is None or v.strip() == "":
        return True
    return v.strip() == "1"


def state_dir() -> pathlib.Path:
    """Where LangGraph checkpointer databases live - outside round output dirs.

    `LANGORCH_STATE_DIR` overrides; otherwise `<RUNS_DIR or runs>/.langgraph`.
    Keeping them out of `<out_dir>` means the closed-round hash manifest never
    includes SQLite bytes.
    """
    env = (os.environ.get("LANGORCH_STATE_DIR") or "").strip()
    if env:
        return pathlib.Path(env)
    runs = (os.environ.get("RUNS_DIR") or "").strip()
    base = pathlib.Path(runs) if runs else (ROOT / "runs")
    return base / ".langgraph"


def int_env(name: str, default: int) -> int:
    v = (os.environ.get(name) or "").strip()
    if not v:
        return default
    try:
        return int(v)
    except ValueError:
        raise SystemExit(f"{name}={v!r} is not an integer")


def float_env(name: str, default: float) -> float:
    v = (os.environ.get(name) or "").strip()
    if not v:
        return default
    try:
        return float(v)
    except ValueError:
        raise SystemExit(f"{name}={v!r} is not a number")


def gateway() -> tuple[str, str, bool]:
    """(base_url, api_key, use_responses_api) for the OpenAI-compatible client."""
    base = (os.environ.get("LANGORCH_BASE_URL") or "").strip() \
        or (os.environ.get("OPENAI_BASE_URL") or "").strip() \
        or DEFAULT_BASE_URL
    key = (os.environ.get("OPENAI_API_KEY") or "").strip() or DEFAULT_API_KEY
    use_resp = env_flag("LANGORCH_USE_RESPONSES_API", True)
    return base, key, use_resp
