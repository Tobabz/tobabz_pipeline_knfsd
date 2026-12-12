#!/usr/bin/env python3
"""The single, fail-closed and mount-isolated entry point for Codex calls."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_SOURCES = ROOT / "1_LLM_With_Static_Analyzer/agents/sources.md"
DEFAULT_SOURCE = ROOT / "0_Pipeline_Preparation/work/src/linux-7.4-rc4"
EXTERNAL_NAMES = ("web_search", "browser_use", "browser_use_external",
                  "in_app_browser")
SANDBOX_FAILURE = 87
ROLE_POLICIES = {
    "triage": "source", "hunt": "source", "form": "source",
    "merge_scan": "source", "merge_confirm": "source",
    "relocate": "source", "meta": "meta", "s2_gen": "source",
    "s2_control": "source", "s3_judge": "source",
}
SYSTEM_PATHS = ("/usr", "/lib", "/lib64", "/bin", "/sbin")
ETC_PATHS = (
    "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
    "/etc/passwd", "/etc/group", "/etc/gai.conf", "/etc/host.conf",
    "/etc/ssl", "/etc/ca-certificates.conf", "/etc/localtime",
)
META_READ_PATHS = (
    "round.json", "RESULT.md", "meta/conclusions.jsonl",
    "meta/s0_blanks.jsonl", "meta/focus_status.jsonl", "meta/manifest.json",
    "1_llm/triage_prompts/manifest.jsonl", "1_llm/hunt",
    "1_llm/pool/candidates.jsonl", "3_test/gate/given_up.jsonl",
    "4_fuzz/fuzz", "diag", "template",
)
_child = None


def _unsafe(argv):
    for i, arg in enumerate(argv):
        low = arg.lower()
        if low == "--search" or low.startswith("--search="):
            return arg
        if low == "--enable" or low.startswith("--enable="):
            return arg
        value = None
        if low in ("-c", "--config") and i + 1 < len(argv):
            value = argv[i + 1]
        elif low.startswith("--config="):
            value = arg.split("=", 1)[1]
        if value is not None:
            key, sep, val = value.partition("=")
            key, val = key.strip().lower(), val.strip().lower()
            if key == "web_search" and (not sep or val != "disabled"):
                return value
            if any(name in key for name in EXTERNAL_NAMES) and val not in (
                    "false", "disabled", "0"):
                return value
    return None


def sources_sha(path=DEFAULT_SOURCES):
    return "sha256:" + hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def _event_names(value):
    out = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in ("type", "name", "tool", "tool_name"):
                text = str(item).lower()
                if any(name in text for name in EXTERNAL_NAMES):
                    out.append(text)
            out.extend(_event_names(item))
    elif isinstance(value, list):
        for item in value:
            out.extend(_event_names(item))
    return out


def inspect_events(event_text, stderr_text=""):
    hits = []
    for number, line in enumerate(event_text.splitlines(), 1):
        if re.match(r"\s*web search:", line, re.I):
            hits.append({"line": number, "kind": "web search text"})
        try:
            event = json.loads(line)
        except ValueError:
            continue
        for name in sorted(set(_event_names(event))):
            hits.append({"line": number, "kind": name})
    for number, line in enumerate(stderr_text.splitlines(), 1):
        if re.match(r"\s*web search:", line, re.I):
            hits.append({"stderr_line": number, "kind": "web search text"})
    return hits


def _write(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8")


def _signal(signum, _frame):
    if _child is not None and _child.poll() is None:
        _child.terminate()
    raise SystemExit(128 + signum)


def _bind(source, dest=None, mode="ro", label=""):
    original = pathlib.Path(source)
    resolved = original.resolve()
    return {"source": str(resolved), "dest": str(dest or original),
            "mode": mode, "label": label or resolved.name}


def _release_root(binary):
    parts = binary.parts
    if "releases" in parts:
        i = parts.index("releases")
        if i + 1 < len(parts):
            return pathlib.Path(*parts[:i + 2])
    return binary.parent


def _safe_source_dir(path):
    path = pathlib.Path(path).resolve()
    forbidden = {pathlib.Path(p) for p in (
        "/", "/opt", "/etc", "/var", "/run", "/boot", "/sys", "/proc",
        "/dev", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/home",
        "/root", "/mnt", "/media", "/srv")}
    forbidden.update((ROOT, ROOT / "runs", ROOT / "archive",
                      pathlib.Path.home()))
    if path in forbidden or any(root in path.parents for root in (
            ROOT / "archive", ROOT / "runs/_backup")):
        raise ValueError(f"a broad or sensitive add-dir is forbidden: {path}")
    if not path.is_dir():
        raise ValueError(f"the source add-dir is not a directory: {path}")
    return path


def sandbox_plan(role, work_dir, add_dirs, schema, output_stage,
                 codex_binary, auth_file):
    if role not in ROLE_POLICIES:
        raise ValueError(f"unknown Codex role: {role}")
    work_dir = pathlib.Path(work_dir).resolve()
    schema = pathlib.Path(schema).resolve() if schema else None
    codex_binary = pathlib.Path(codex_binary).resolve()
    auth_file = pathlib.Path(auth_file).resolve()
    specs = []
    for path in SYSTEM_PATHS:
        if pathlib.Path(path).exists():
            specs.append(_bind(path, label="system"))
    for path in ETC_PATHS:
        if pathlib.Path(path).exists():
            specs.append(_bind(path, label="dns-tls-user"))
    specs.append(_bind(_release_root(codex_binary), label="codex-release"))
    specs.append(_bind(auth_file, mode="rw", label="codex-auth"))
    specs.append(_bind(work_dir, label="call-work"))
    if schema:
        if not schema.is_file():
            raise ValueError(f"the output schema is missing: {schema}")
        specs.append(_bind(schema, label="output-schema"))

    visible_add_dirs = []
    policy = ROLE_POLICIES[role]
    add_dirs = [pathlib.Path(path).resolve() for path in add_dirs]
    if policy == "source":
        if not add_dirs:
            add_dirs = [DEFAULT_SOURCE.resolve()]
        if len(add_dirs) != 1:
            raise ValueError(f"{role} needs exactly one source add-dir")
        source = _safe_source_dir(add_dirs[0])
        specs.append(_bind(source, label="kernel-source"))
        visible_add_dirs.append(source)
    else:
        if len(add_dirs) != 1:
            raise ValueError("meta needs exactly one round add-dir")
        round_dir = add_dirs[0]
        if not (round_dir / "round.json").is_file():
            raise ValueError(f"the meta add-dir is not one round: {round_dir}")
        visible_add_dirs.append(round_dir)
        for rel in META_READ_PATHS:
            path = round_dir / rel
            if path.exists():
                specs.append(_bind(path, label=f"meta:{rel}"))
    specs.append(_bind(output_stage, "/pipeline-output", mode="rw",
                       label="call-output"))
    return {"role": role, "policy": policy, "binds": specs,
            "add_dirs": [str(path) for path in visible_add_dirs],
            "virtual_dirs": [str(visible_add_dirs[0])] if policy == "meta" else []}


def bind_manifest(plan):
    rows = []
    for spec in plan["binds"]:
        source = spec["source"]
        if spec["label"] == "codex-auth":
            source = "<auth>"
        elif spec["label"] == "call-output":
            source = "<call-output>"
        rows.append({"source": source, "dest": spec["dest"],
                     "mode": spec["mode"], "label": spec["label"]})
    return rows


def bind_sha(plan):
    raw = json.dumps(bind_manifest(plan), sort_keys=True,
                     separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _parents(path):
    path = pathlib.PurePosixPath(path)
    return [str(pathlib.PurePosixPath(*path.parts[:i]))
            for i in range(2, len(path.parts))]


def bwrap_command(plan, home, codex_binary, codex_args):
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise FileNotFoundError("bubblewrap (bwrap) is not on PATH")
    home = pathlib.Path(home).resolve()
    auth_dest = home / ".codex/auth.json"
    release = _release_root(pathlib.Path(codex_binary).resolve())
    cmd = [bwrap, "--unshare-all", "--share-net", "--die-with-parent",
           "--new-session", "--proc", "/proc", "--dev", "/dev",
           "--tmpfs", "/tmp"]
    made = set()

    def directory(path):
        path = str(path)
        if path not in made:
            cmd.extend(["--dir", path])
            made.add(path)

    for path in ("/etc", "/home", str(home)):
        directory(path)
    cmd.extend(["--tmpfs", str(home / ".codex")])
    made.add(str(home / ".codex"))
    for path in _parents(release) + _parents(auth_dest):
        if path.startswith(str(home / ".codex")):
            directory(path)
    for path in plan["virtual_dirs"]:
        for parent in _parents(pathlib.PurePosixPath(path) / "child"):
            directory(parent)
    for spec in plan["binds"]:
        dest = spec["dest"]
        if dest not in SYSTEM_PATHS and not dest.startswith("/etc/"):
            for parent in _parents(dest):
                if not (parent == str(home / ".codex") or
                        parent.startswith(str(home / ".codex") + "/")):
                    directory(parent)
        flag = "--bind" if spec["mode"] == "rw" else "--ro-bind"
        cmd.extend([flag, spec["source"], dest])
    cmd += ["--setenv", "HOME", str(home), "--setenv", "TMPDIR", "/tmp",
            "--setenv", "GIT_DIR", "/nonexistent", "--setenv", "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "--", str(pathlib.Path(codex_binary).resolve()), *codex_args]
    return cmd


def _audit_record(started, source_rule, role, plan, **fields):
    record = {"at": started, "sources_rule_sha256": sources_sha(source_rule),
              "git_dir": "/nonexistent", "sandboxed": bool(plan),
              "sandbox_role": role,
              "sandbox_bind_sha256": bind_sha(plan) if plan else None,
              "sandbox_binds": bind_manifest(plan) if plan else [],
              "fixed_options": [
                  "--ignore-user-config", "--strict-config", "web_search=disabled",
                  "browser_use=false", "browser_use_external=false",
                  "in_app_browser=false", "--json", "-s=read-only"]}
    record.update(fields)
    return record


def main(argv):
    wall_started = time.monotonic()
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    bad = _unsafe(argv[1:])
    if bad:
        print(f"refusing an option that can enable an external source: {bad}",
              file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", required=True, choices=tuple(ROLE_POLICIES))
    ap.add_argument("--model", required=True)
    ap.add_argument("--effort", required=True)
    ap.add_argument("--cyber", default="")
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--add-dir", action="append", default=[])
    ap.add_argument("--output-schema", default="")
    ap.add_argument("--output", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--sources-rule", default=str(DEFAULT_SOURCES))
    a = ap.parse_args(argv[1:])

    source_rule = pathlib.Path(a.sources_rule).resolve()
    if not source_rule.is_file():
        print(f"the fixed source rule is missing: {source_rule}", file=sys.stderr)
        return 2
    work_dir = pathlib.Path(a.work_dir).resolve()
    agents_file = work_dir / "AGENTS.md"
    try:
        assembled, fixed_rule = agents_file.read_bytes(), source_rule.read_bytes()
    except OSError as exc:
        print(f"cannot read the assembled agent instructions: {exc}", file=sys.stderr)
        return 2
    if not assembled.endswith(fixed_rule):
        print(f"the assembled AGENTS.md does not end with the fixed source rule: "
              f"{agents_file}", file=sys.stderr)
        return 2

    out, log = pathlib.Path(a.output).resolve(), pathlib.Path(a.log).resolve()
    stderr_log = pathlib.Path(str(log) + ".stderr")
    audit = log.parent / "audit" / f"{log.name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    log.parent.mkdir(parents=True, exist_ok=True)
    output_stage = pathlib.Path(tempfile.mkdtemp(
        prefix=f".{out.name}.sandbox.", dir=out.parent))
    stage_output = output_stage / out.name
    prompt = sys.stdin.buffer.read()
    env = dict(os.environ)
    env.update({"GIT_DIR": "/nonexistent", "TMPDIR": "/tmp"})
    home = pathlib.Path.home().resolve()
    auth = home / ".codex/auth.json"
    codex_name = shutil.which("codex", path=env.get("PATH"))
    plan = None
    try:
        if not codex_name:
            raise FileNotFoundError("codex is not on PATH")
        if not shutil.which("bwrap", path=env.get("PATH")):
            raise FileNotFoundError("bubblewrap (bwrap) is not on PATH")
        if not auth.is_file():
            raise FileNotFoundError("the Codex login file ~/.codex/auth.json is missing")
        codex_binary = pathlib.Path(codex_name).resolve()
        plan = sandbox_plan(a.role, work_dir, a.add_dir, a.output_schema,
                            output_stage, codex_binary, auth)
        codex_args = ["exec", "--ignore-user-config", "--strict-config", "-c",
                      "web_search=disabled", "--disable", "browser_use", "--disable",
                      "browser_use_external", "--disable", "in_app_browser", "--json",
                      "-m", a.model, "-c", f"model_reasoning_effort={a.effort}"]
        if a.cyber:
            codex_args += ["--cyber-access-program", a.cyber]
        codex_args += ["-s", "read-only", "--skip-git-repo-check", "--ephemeral",
                       "-C", str(work_dir)]
        for directory in plan["add_dirs"]:
            codex_args += ["--add-dir", directory]
        if a.output_schema:
            codex_args += ["--output-schema", str(pathlib.Path(a.output_schema).resolve())]
        codex_args += ["-o", f"/pipeline-output/{out.name}", "-"]
        cmd = bwrap_command(plan, home, codex_binary, codex_args)
    except (OSError, ValueError) as exc:
        text = f"Codex read isolation could not be started: {exc}\n"
        _write(log, "")
        _write(stderr_log, text)
        elapsed = time.monotonic() - wall_started
        _write(audit, json.dumps(_audit_record(
            started, source_rule, a.role, plan, returncode=SANDBOX_FAILURE,
            accepted=False, external_tool_uses=0, external_tool_events=[],
            sandbox_start_failed=True, sandbox_setup_seconds=elapsed,
            wall_seconds=elapsed), indent=2) + "\n")
        out.unlink(missing_ok=True)
        shutil.rmtree(output_stage, ignore_errors=True)
        print(text, end="", file=sys.stderr)
        return SANDBOX_FAILURE

    setup_seconds = time.monotonic() - wall_started
    global _child
    old_handlers = {}
    try:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            old_handlers[sig] = signal.signal(sig, _signal)
        _child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env)
        stdout, stderr = _child.communicate(prompt)
        rc = _child.returncode
    finally:
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
    event_text, stderr_text = (stdout.decode("utf-8", "replace"),
                               stderr.decode("utf-8", "replace"))
    _write(log, event_text)
    _write(stderr_log, stderr_text)
    if stderr_text:
        sys.stderr.write(stderr_text)
    hits = inspect_events(event_text, stderr_text)
    accepted = rc == 0 and not hits and stage_output.is_file() \
        and stage_output.stat().st_size > 0
    sandbox_start_failed = rc != 0 and not event_text.strip() and \
        (stderr_text.lstrip().startswith("bwrap:") or "bubblewrap" in stderr_text.lower())
    _write(audit, json.dumps(_audit_record(
        started, source_rule, a.role, plan, returncode=rc, accepted=accepted,
        external_tool_uses=len(hits), external_tool_events=hits,
        sandbox_start_failed=sandbox_start_failed,
        sandbox_setup_seconds=setup_seconds,
        wall_seconds=time.monotonic() - wall_started),
        ensure_ascii=False, indent=2) + "\n")
    try:
        if hits:
            out.unlink(missing_ok=True)
            print("external web/browser tool use was observed; discarding the output",
                  file=sys.stderr)
            return 86
        if accepted:
            os.replace(stage_output, out)
            return 0
        out.unlink(missing_ok=True)
        return rc or 1
    finally:
        shutil.rmtree(output_stage, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
