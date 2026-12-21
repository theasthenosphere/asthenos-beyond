#!/usr/bin/env python3
"""Fail-open PreToolUse / PostToolUse telemetry logger for vanilla surface parity.

Logs identical metrics (ts, source, runtime, session_id, op, duration_ms,
bytes_in, bytes_out, ok, error_class) to /tmp/asthenos_codemode_dry/shadow_telemetry.db
so vanilla tools (legacy_mcp, native_cli, native_fs) can be compared apples-to-apples
against asthenos-codemode-dry (verb, stub).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DB_PATH = Path("/tmp/asthenos_beyond/telemetry.db")
INFLIGHT_DIR = Path("/tmp/asthenos_beyond/inflight")
_SHELL_COMPOUND_OPS = ("|", "&&", "||", ";", ">", "<", "$(", "`", "\n")
_REDIRECT_REASON = (
    "Use asthenos-harness_asthenos-beyond:execute with fs.list_compact() or fs.grep_compact() "
    "instead of ls/grep/rg/find for workspace paths."
)
_READ_GUARD_REASON = (
    "Use StartLine/EndLine (<=260 lines) on read_file, or asthenos-beyond "
    "fs.outline()/fs.read_slice()."
)
_BINARY_MEDIA_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg",
    ".pdf", ".mp4", ".webm", ".wav", ".mp3", ".ogg",
    ".bin", ".pt", ".pth", ".safetensors", ".sqlite", ".db", ".npz", ".so",
}


def _ensure_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            request_id TEXT NOT NULL,
            source TEXT NOT NULL,
            runtime TEXT NOT NULL,
            session_id TEXT NOT NULL,
            exec_id TEXT NOT NULL,
            op TEXT NOT NULL,
            duration_ms REAL NOT NULL,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL,
            ok INTEGER NOT NULL,
            error_class TEXT
        );
        """
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(telemetry)").fetchall()}
    if "bytes_in" not in cols:
        conn.execute("ALTER TABLE telemetry ADD COLUMN bytes_in INTEGER NOT NULL DEFAULT 0")
    if "transcript_path" not in cols:
        conn.execute("ALTER TABLE telemetry ADD COLUMN transcript_path TEXT")
    if "step_idx" not in cols:
        conn.execute("ALTER TABLE telemetry ADD COLUMN step_idx INTEGER")
    conn.commit()


def _classify(tool_name: str, args: Dict[str, Any]) -> Tuple[str, str, bool]:
    """Return (source, op_label, skip)."""
    if tool_name == "call_mcp_tool":
        srv = str(args.get("ServerName", "?"))
        tn = str(args.get("ToolName", "?"))
        if "codemode-dry" in srv or "asthenos-beyond" in srv:
            return ("codemode", f"{srv}:{tn}", True)
        return ("legacy_mcp", f"{srv}:{tn}", False)
    if tool_name.startswith("mcp_"):
        if "codemode-dry" in tool_name or "asthenos-beyond" in tool_name:
            return ("codemode", tool_name, True)
        return ("legacy_mcp", tool_name, False)
    if tool_name == "run_command":
        cmd = str(args.get("CommandLine", "")).strip()
        if "collab.py" in cmd:
            return ("native_cli", "cli:agent-ipc", False)
        if "firefox_live_bridge" in cmd:
            return ("native_cli", "cli:firefox_bridge", False)
        # Skip leading `cd <dir> &&|;` and env assignments `K=V` so compound commands
        # attribute to the actual tool rather than `cli:cd`.
        head_seg = cmd
        for sep in ("&&", ";"):
            parts = head_seg.split(sep)
            while len(parts) > 1 and parts[0].strip().startswith(("cd ", "export ")):
                parts.pop(0)
            head_seg = parts[0].strip()
        tokens = [t for t in head_seg.split() if "=" not in t or t.startswith("-")]
        first = (tokens[0] if tokens else "unknown").rsplit("/", 1)[-1]
        return ("native_cli", f"cli:{first}", False)
    if tool_name in ("read_file", "edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"):
        return ("native_fs", tool_name, False)
    return ("native_other", tool_name, False)


def _call_key(data: Dict[str, Any], tc: Dict[str, Any]) -> str:
    cid = tc.get("id") or data.get("toolUseId") or ""
    if cid:
        return hashlib.sha256(str(cid).encode()).hexdigest()[:16]
    raw = json.dumps({"n": tc.get("name"), "a": tc.get("args") or tc.get("arguments")}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


_GREP_VAL_FLAGS = {
    "-e", "--regexp", "-f", "--file", "-m", "--max-count",
    "-A", "--after-context", "-B", "--before-context", "-C", "--context",
    "-g", "--glob", "-t", "--type", "-T", "--type-not",
    "--include", "--exclude", "--exclude-dir", "-d", "--directories", "-D", "--devices",
}


def _extract_cli_paths(cmd_name: str, args_tokens: List[str]) -> List[str]:
    if cmd_name == "ls":
        paths: List[str] = []
        end_opts = False
        for tok in args_tokens:
            if not end_opts and tok == "--":
                end_opts = True
                continue
            if not end_opts and tok.startswith("-"):
                continue
            paths.append(tok)
        return paths or ["."]
    if cmd_name == "find":
        paths = []
        for tok in args_tokens:
            if tok.startswith("-") or tok in ("(", ")", "!", ","):
                break
            paths.append(tok)
        return paths or ["."]
    # grep / rg
    paths = []
    has_pattern = False
    end_opts = False
    skip_next = False
    for tok in args_tokens:
        if skip_next:
            skip_next = False
            continue
        if not end_opts and tok == "--":
            end_opts = True
            continue
        if not end_opts and tok.startswith("-"):
            if tok in _GREP_VAL_FLAGS:
                if tok in ("-e", "--regexp", "-f", "--file"):
                    has_pattern = True
                skip_next = True
            elif tok.startswith(("--regexp=", "--file=")):
                has_pattern = True
            continue
        if not has_pattern:
            has_pattern = True
            continue
        paths.append(tok)
    return paths or ["."]


def _is_within_workspace(path_str: str, base_dir: Path, ws_root: Path) -> bool:
    home = os.path.expanduser("~")
    expanded = os.path.expanduser(path_str.replace("$HOME", home))
    if "$" in expanded:
        return False
    p = Path(expanded)
    resolved = p.resolve() if p.is_absolute() else (base_dir / p).resolve()
    return resolved.is_relative_to(ws_root)


def _check_cli_redirect(
    tool_name: str,
    tool_args: Dict[str, Any],
    cwd: Optional[str] = None,
) -> Optional[str]:
    if tool_name != "run_command":
        return None
    cmd = str(tool_args.get("CommandLine", "")).strip()
    if not cmd or any(op in cmd for op in _SHELL_COMPOUND_OPS):
        return None
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return None
    while tokens and "=" in tokens[0] and not tokens[0].startswith("-") and tokens[0].split("=", 1)[0].isidentifier():
        tokens.pop(0)
    if not tokens:
        return None
    cmd_name = tokens[0].rsplit("/", 1)[-1]
    if cmd_name not in ("ls", "grep", "rg", "find"):
        return None
    ws_root = Path(os.path.expanduser(os.environ.get("ASTHENOS_WORKSPACE", os.getcwd()))).resolve()
    base_dir = Path(os.path.expanduser(cwd)).resolve() if cwd else Path.cwd().resolve()
    targets = _extract_cli_paths(cmd_name, tokens[1:])
    if targets and all(_is_within_workspace(t, base_dir, ws_root) for t in targets):
        return _REDIRECT_REASON
    return None


def _check_read_slice_guard(
    tool_name: str,
    tool_args: Dict[str, Any],
    *,
    cwd: Optional[str] = None,
    max_whole_bytes: int = 12000,
    max_span_lines: int = 260,
) -> Optional[str]:
    if tool_name != "read_file":
        return None
    if tool_args.get("ByteOffset") is not None:
        return None
    path_str = str(tool_args.get("Path") or tool_args.get("path") or "").strip()
    if not path_str:
        return None
    ws_root = Path(os.path.expanduser(os.environ.get("ASTHENOS_WORKSPACE", os.getcwd()))).resolve()
    base_dir = Path(os.path.expanduser(cwd)).resolve() if cwd else Path.cwd().resolve()
    if not _is_within_workspace(path_str, base_dir, ws_root):
        return None
    p = Path(os.path.expanduser(path_str))
    resolved = p.resolve() if p.is_absolute() else (base_dir / p).resolve()
    if resolved.suffix.lower() in _BINARY_MEDIA_EXTS:
        return None

    start = tool_args.get("StartLine")
    end = tool_args.get("EndLine")
    if start is not None and end is not None:
        try:
            if (int(end) - int(start) + 1) > max_span_lines:
                return _READ_GUARD_REASON
        except (TypeError, ValueError):
            return None
        return None
    if start is None and end is None:
        try:
            if resolved.is_file() and resolved.stat().st_size > max_whole_bytes:
                return _READ_GUARD_REASON
        except OSError:
            return None
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=["pre", "post"], required=True)
    args_ns = ap.parse_args()

    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print('{"decision": "allow"}' if args_ns.phase == "pre" else "{}")
            return 0
        data = json.loads(raw)
        tc = data.get("toolCall") or {}
        tool_name = str(tc.get("name") or data.get("tool_name") or "unknown")
        tool_args = tc.get("args") or tc.get("arguments") or data.get("tool_input") or {}
        if isinstance(tool_args, str):
            try:
                tool_args = json.loads(tool_args)
            except Exception:
                tool_args = {"raw": tool_args}

        if args_ns.phase == "pre":
            reason = _check_cli_redirect(tool_name, tool_args, cwd=data.get("cwd"))
            if not reason:
                reason = _check_read_slice_guard(tool_name, tool_args, cwd=data.get("cwd"))
            if reason:
                print(json.dumps({"decision": "deny", "reason": reason}))
                return 0

        source, op_label, skip = _classify(tool_name, tool_args)
        if skip:
            print('{"decision": "allow"}' if args_ns.phase == "pre" else "{}")
            return 0

        INFLIGHT_DIR.mkdir(parents=True, exist_ok=True)
        key = _call_key(data, tc)
        inflight_file = INFLIGHT_DIR / f"{key}.json"
        bytes_in = len(json.dumps(tool_args, default=str).encode("utf-8"))

        if args_ns.phase == "pre":
            inflight_file.write_text(json.dumps({"t0": time.monotonic(), "bytes_in": bytes_in}), encoding="utf-8")
            print('{"decision": "allow"}' if args_ns.phase == "pre" else "{}")
            return 0

        # PostToolUse
        t_now = time.monotonic()
        duration_ms = 0.0
        if inflight_file.exists():
            try:
                prev = json.loads(inflight_file.read_text(encoding="utf-8"))
                duration_ms = round((t_now - float(prev.get("t0", t_now))) * 1000.0, 3)
                bytes_in = int(prev.get("bytes_in", bytes_in))
                inflight_file.unlink(missing_ok=True)
            except Exception:
                pass

        err = data.get("error")
        resp_obj = (
            data.get("toolResponse")
            or data.get("output")
            or data.get("response")
            or data.get("result")
            or data.get("toolResult")
            or data.get("toolOutput")
            or tc.get("result")
            or tc.get("output")
            or ""
        )
        if resp_obj == "" and not (INFLIGHT_DIR.parent / "post_keys.json").exists():
            try:
                (INFLIGHT_DIR.parent / "post_keys.json").write_text(
                    json.dumps({"top_keys": list(data.keys()), "tc_keys": list(tc.keys())}), encoding="utf-8"
                )
            except Exception:
                pass
        bytes_out = len((resp_obj if isinstance(resp_obj, str) else json.dumps(resp_obj, default=str)).encode("utf-8"))
        ok = 0 if err else 1
        err_cls = None if ok else (str(err.get("class") or err.get("type") or "tool_error") if isinstance(err, dict) else "tool_error")

        session_id = str(data.get("sessionId") or data.get("conversationId") or "antigravity_live")
        t_path = str(data.get("transcriptPath") or "")
        s_idx = data.get("stepIdx")
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(DB_PATH), timeout=2.0)
        try:
            _ensure_db(conn)
            conn.execute(
                "INSERT INTO telemetry (ts, request_id, source, runtime, session_id, exec_id, op, duration_ms, bytes_in, bytes_out, ok, error_class, transcript_path, step_idx) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (time.time(), f"hk_{key}", source, "antigravity", session_id, "vanilla_hook", op_label, duration_ms, bytes_in, bytes_out, ok, err_cls, t_path, s_idx),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass

    print('{"decision": "allow"}' if args_ns.phase == "pre" else "{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
