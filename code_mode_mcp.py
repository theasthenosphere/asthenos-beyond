"""Dry Parent MCP Broker + Sandboxed execute() for Asthenosphere V2.5.2."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from asthenos_guard import (
    ApprovalGrant,
    CanonicalRegistry,
    ExecutionAuthority,
    GuardError,
    canonical_json_hash,
)
from asthenos_sdk import DryStateStore, register_dry_sdk


STATIC_VERB_MENU = """Asthenos V2 Hybrid Surface (Duality: native read_file/edit_file stay primary for single file ops; single Asthenos ops -> in-process narrow verb; >=2 dependent steps/filtering -> execute(); exploratory -> pause_for_steer()):
- mem: mem.search, mem.read, mem.recall_chain, mem.write_propose, mem.get_mutation_status
- ipc: ipc.unread, ipc.read, ipc.post, ipc.lock
- fs (execute): fs.list_compact, fs.grep_compact, fs.read_slice, fs.outline, fs.read_many, fs.read, fs.diff, fs.apply
- distill: distill(text, pattern, max_bytes=4096)
- discovery: search(query, scope='all')"""


def _try_fast_path_single_call(code: str) -> Optional[tuple[str, Dict[str, Any]]]:
    """Deterministically detect a trivial single-call script with literal kwargs so it skips sandbox spawn."""
    try:
        tree = ast.parse(code.strip(), mode="exec")
    except SyntaxError:
        return None
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.Expr):
        return None
    expr = tree.body[0].value
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "result":
        if len(expr.args) != 1 or expr.keywords:
            return None
        expr = expr.args[0]
    if not isinstance(expr, ast.Call) or expr.args:
        return None
    if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name):
        ns = expr.func.value.id
        if ns not in ("fs", "mem", "ipc", "devtools"):
            return None
        op_name = f"{ns}.{expr.func.attr}"
    elif isinstance(expr.func, ast.Name) and expr.func.id == "distill":
        op_name = "distill"
    else:
        return None
    kwargs: Dict[str, Any] = {}
    for kw in expr.keywords:
        if kw.arg is None:
            return None
        try:
            kwargs[kw.arg] = ast.literal_eval(kw.value)
        except Exception:
            return None
    return op_name, kwargs


_SANDBOX_RUNNER = r"""
import json, os, socket, sys, traceback, io, contextlib

fd = int(sys.argv[1])
code_path = sys.argv[2]
state_path = sys.argv[3]
sock = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)
sock_r = sock.makefile("r", encoding="utf-8")
sock_w = sock.makefile("w", encoding="utf-8")

def _rpc(op, args):
    req = json.dumps({"op": op, "args": args}) + "\n"
    sock_w.write(req)
    sock_w.flush()
    line = sock_r.readline()
    if not line:
        raise RuntimeError("Parent broker closed RPC pipe")
    resp = json.loads(line)
    if not resp.get("ok"):
        err = resp.get("error", {})
        raise RuntimeError(json.dumps(err))
    return resp.get("result")

class _NS:
    def __init__(self, prefix):
        self._p = prefix
    def __getattr__(self, name):
        op = f"{self._p}.{name}" if self._p else name
        def _call(*args, **kwargs):
            payload = dict(kwargs)
            if args:
                payload["__pos_args__"] = list(args)
            return _rpc(op, payload)
        return _call

class _SteerPause(Exception):
    def __init__(self, evidence, hint, state):
        self.evidence = evidence
        self.hint = hint
        self.state = state

_res_holder = {"set": False, "val": None}
def result(obj):
    _res_holder["set"] = True
    _res_holder["val"] = obj
    return obj

def pause_for_steer(evidence, hint="", state=None):
    raise _SteerPause(evidence, hint, state)

explore_state = json.loads(open(state_path, "r", encoding="utf-8").read())

env = {
    "__builtins__": {
        "len": len, "range": range, "min": min, "max": max, "sum": sum,
        "sorted": sorted, "enumerate": enumerate, "zip": zip, "any": any, "all": all,
        "dict": dict, "list": list, "tuple": tuple, "set": set,
        "str": str, "int": int, "float": float, "bool": bool, "print": print,
        "isinstance": isinstance, "Exception": Exception, "RuntimeError": RuntimeError,
    },
    "mem": _NS("mem"),
    "ipc": _NS("ipc"),
    "fs": _NS("fs"),
    "devtools": _NS("devtools"),
    "distill": lambda **kw: _rpc("distill", kw),
    "result": result,
    "pause_for_steer": pause_for_steer,
    "explore_state": explore_state,
    "json": json,
}

stdout_buf = io.StringIO()
stderr_buf = io.StringIO()
code = open(code_path, "r", encoding="utf-8").read()
try:
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        exec(compile(code, "<execute>", "exec"), env, env)
    print(json.dumps({"ok": True, "status": "completed", "result": _res_holder["val"], "stdout": stdout_buf.getvalue(), "stderr": stderr_buf.getvalue()}))
except _SteerPause as sp:
    print(json.dumps({
        "ok": True,
        "status": "paused_for_steer",
        "evidence": sp.evidence,
        "hint": sp.hint,
        "state": sp.state,
        "stdout": stdout_buf.getvalue(),
        "stderr": stderr_buf.getvalue(),
    }))
except Exception as e:
    print(json.dumps({
        "ok": False,
        "status": "failed",
        "result": None,
        "stdout": stdout_buf.getvalue(),
        "stderr": stderr_buf.getvalue(),
        "error": str(e),
        "traceback": traceback.format_exc(),
    }))
"""


class ParentMCPBroker:
    """Dry Parent MCP Broker enforcing identity, canonical dispatch, and sandboxed execute()."""

    def __init__(
        self,
        runtime: str,
        session_id: str,
        manifest_path: Path,
        workspace_root: Path,
        state_db: Path,
        *,
        use_live_samia: bool = False,
        use_live_ipc: bool = False,
        shadow_mode: bool = False,
    ) -> None:
        self.runtime = runtime
        self.session_id = session_id
        self.shadow_mode = shadow_mode
        self.registry = CanonicalRegistry(manifest_path, workspace_root)
        self.store = DryStateStore(state_db)
        register_dry_sdk(self.registry, self.store, use_live_samia=use_live_samia, use_live_ipc=use_live_ipc)
        self._write_lock = threading.Lock()
        self._resume_tokens: Dict[str, Dict[str, Any]] = {}
        self._explore_sessions: Dict[str, Any] = {}

    def _new_authority(self, exec_id: Optional[str] = None, allowed_ops: Optional[List[str]] = None) -> ExecutionAuthority:
        rt_cfg = self.registry.manifest["runtimes"].get(self.runtime, {})
        max_idx = ["ordinary_read", "sensitive_read", "reversible_edit", "destructive", "external", "irreversible"].index(
            rt_cfg.get("max_impact_without_approval", "ordinary_read")
        )
        impacts = ["ordinary_read", "sensitive_read", "reversible_edit", "destructive", "external", "irreversible"][: max_idx + 1]
        if rt_cfg.get("can_authoritative_commit"):
            impacts.append("irreversible")
        return ExecutionAuthority(
            runtime=self.runtime,
            session_id=self.session_id,
            exec_id=exec_id or f"exec_{uuid.uuid4().hex[:10]}",
            allowed_operations=allowed_ops,
            resource_scope=[str(self.registry.workspace_root)],
            impact_classes=impacts,
            policy_version=self.registry.policy_version,
            expires_at=time.time() + 300,
        )

    def search(self, query: str, scope: str = "all") -> Dict[str, Any]:
        allowed = self.registry.list_allowed_ops(self.runtime)
        q = query.lower().strip()
        matches = []
        for name, meta in allowed.items():
            if scope != "all" and meta["plane"] != scope and not name.startswith(scope + "."):
                continue
            if not q or q in name.lower() or q in meta["plane"].lower():
                matches.append({"op": name, "plane": meta["plane"], "impact": meta["impact"], "narrow_verb": meta.get("narrow_verb", False)})
        matches = matches[:8]
        out = {"scope": scope, "count": len(matches), "results": matches}
        # Cap ~2 KB
        raw = json.dumps(out)
        if len(raw) > 2048:
            out["results"] = out["results"][:4]
            out["truncated"] = True
        return out

    def call_verb(
        self,
        op_name: str,
        args: Dict[str, Any],
        approval: Optional[ApprovalGrant] = None,
        authority: Optional[ExecutionAuthority] = None,
        source: str = "verb",
    ) -> Dict[str, Any]:
        auth = authority or self._new_authority()
        req_id = f"req_{uuid.uuid4().hex[:10]}"
        t0 = time.monotonic()
        bytes_in = len(json.dumps(args, default=str))
        is_write = self.registry.manifest["operations"].get(op_name, {}).get("writable", False)
        if self.shadow_mode and is_write:
            res = {
                "shadow_observed": True,
                "would_mutate": op_name,
                "source": source,
                "runtime": auth.runtime,
                "note": "ASTHENOS_SHADOW_MODE=1: mutation classified & logged without executing",
            }
            dur = round((time.monotonic() - t0) * 1000, 3)
            self.store.log_telemetry(req_id, source, auth, op_name, dur, len(json.dumps(res)), True, bytes_in=bytes_in)
            return {"ok": True, "result": res, "exec_id": auth.exec_id}
        try:
            if is_write:
                with self._write_lock:
                    res = self.registry.authorize_and_dispatch(auth, source, op_name, args, approval=approval)
            else:
                res = self.registry.authorize_and_dispatch(auth, source, op_name, args, approval=approval)
            dur = round((time.monotonic() - t0) * 1000, 3)
            self.store.log_telemetry(req_id, source, auth, op_name, dur, len(json.dumps(res, default=str)), True, bytes_in=bytes_in)
            return {"ok": True, "result": res, "exec_id": auth.exec_id}
        except GuardError as ge:
            dur = round((time.monotonic() - t0) * 1000, 3)
            self.store.log_telemetry(req_id, source, auth, op_name, dur, 0, False, ge.error_class, bytes_in=bytes_in)
            return {"ok": False, "result": None, "error": ge.to_dict(), "exec_id": auth.exec_id}
        except Exception as exc:
            dur = round((time.monotonic() - t0) * 1000, 3)
            self.store.log_telemetry(req_id, source, auth, op_name, dur, 0, False, "runtime_exception", bytes_in=bytes_in)
            return {"ok": False, "result": None, "error": {"class": "runtime_exception", "message": str(exc)}, "exec_id": auth.exec_id}

    def execute(
        self,
        code: str,
        timeout_s: int = 30,
        *,
        use_bwrap: bool = True,
        use_cgroup: bool = False,
        resume_token: Optional[str] = None,
        explore_session_id: Optional[str] = None,
        auto_route: bool = True,
    ) -> Dict[str, Any]:
        # Deterministic programmatic split: trivial 1-call scripts fast-path in-process (~2ms)
        if auto_route and not resume_token and not explore_session_id:
            fast = _try_fast_path_single_call(code)
            if fast is not None:
                op_name, kwargs = fast
                out = self.call_verb(op_name, kwargs, source="verb")
                out["routed_via"] = "in_process_fast_path"
                return out

        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        exec_id = f"exec_{uuid.uuid4().hex[:10]}"
        if resume_token:
            tok = self._resume_tokens.get(resume_token)
            if not tok or tok["session_id"] != self.session_id or tok["code_hash"] != code_hash or time.time() > tok["expires_at"]:
                return {"ok": False, "result": None, "stdout": "", "stderr": "", "error": {"class": "handle_expired", "message": "Invalid or expired resume_token"}}
            exec_id = tok["exec_id"]

        prior_explore_state = None
        if explore_session_id:
            if explore_session_id not in self._explore_sessions:
                return {"ok": False, "result": None, "stdout": "", "stderr": "", "error": {"class": "handle_expired", "message": f"Unknown explore_session_id: {explore_session_id}"}}
            prior_explore_state = self._explore_sessions[explore_session_id]

        auth = self._new_authority(exec_id=exec_id)
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        os.set_inheritable(child_sock.fileno(), True)

        completed_steps: List[str] = []
        stop_evt = threading.Event()

        def _serve_rpc() -> None:
            with parent_sock.makefile("r", encoding="utf-8") as sr, parent_sock.makefile("w", encoding="utf-8") as sw:
                while not stop_evt.is_set():
                    line = sr.readline()
                    if not line:
                        break
                    req = json.loads(line)
                    op = req.get("op", "")
                    args = req.get("args", {})
                    resp = self.call_verb(op, args, authority=auth, source="stub")
                    if resp["ok"]:
                        completed_steps.append(op)
                    sw.write(json.dumps(resp, default=str) + "\n")
                    sw.flush()

        t = threading.Thread(target=_serve_rpc, daemon=True)
        t.start()

        with tempfile.TemporaryDirectory(prefix="asthenos_exec_") as tmpd:
            runner_p = Path(tmpd) / "runner.py"
            code_p = Path(tmpd) / "script.py"
            state_p = Path(tmpd) / "explore_state.json"
            runner_p.write_text(_SANDBOX_RUNNER, encoding="utf-8")
            code_p.write_text(code, encoding="utf-8")
            state_p.write_text(json.dumps(prior_explore_state), encoding="utf-8")

            py_cmd = [sys.executable, str(runner_p), str(child_sock.fileno()), str(code_p), str(state_p)]
            cmd: List[str] = []
            if use_cgroup and shutil.which("systemd-run"):
                cmd.extend(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=256M", "-p", "TasksMax=32", "--"])
            if use_bwrap and shutil.which("bwrap"):
                bwrap_cmd = [
                    "bwrap",
                    "--ro-bind", "/usr", "/usr",
                    "--ro-bind", "/lib", "/lib",
                    "--ro-bind", "/lib64", "/lib64",
                    "--ro-bind", "/bin", "/bin",
                    "--ro-bind", tmpd, tmpd,
                    "--proc", "/proc",
                    "--dev", "/dev",
                    "--unshare-pid",
                    "--die-with-parent",
                ]
                home_local = str(Path.home() / ".local")
                if os.path.exists(home_local):
                    bwrap_cmd.extend(["--ro-bind", home_local, home_local])
                bwrap_cmd.extend(["--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", tmpd, "--"])
                cmd.extend(bwrap_cmd)
            cmd.extend(py_cmd)

            outer_env = {"PATH": "/usr/bin:/bin", "HOME": tmpd}
            for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
                if k in os.environ:
                    outer_env[k] = os.environ[k]

            try:
                proc = subprocess.run(
                    cmd,
                    pass_fds=(child_sock.fileno(),),
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    env=outer_env,
                )
            except subprocess.TimeoutExpired:
                child_sock.close()
                stop_evt.set()
                parent_sock.close()
                rtok = f"res_{uuid.uuid4().hex[:10]}"
                self._resume_tokens[rtok] = {
                    "exec_id": exec_id,
                    "session_id": self.session_id,
                    "code_hash": code_hash,
                    "expires_at": time.time() + 600,
                }
                return {
                    "ok": False,
                    "result": None,
                    "stdout": "",
                    "stderr": "",
                    "completed_steps": completed_steps,
                    "resume_token": rtok,
                    "error": {"class": "timeout", "message": f"Execution exceeded {timeout_s}s"},
                }
            finally:
                try:
                    child_sock.close()
                except Exception:
                    pass
                stop_evt.set()
                try:
                    parent_sock.close()
                except Exception:
                    pass
                t.join(timeout=1.0)

        if proc.returncode != 0:
            return {
                "ok": False,
                "result": None,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "completed_steps": completed_steps,
                "error": {"class": "sandbox_violation", "message": f"Sandbox exited {proc.returncode}: {proc.stderr.strip()}"},
            }
        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception:
            return {
                "ok": False,
                "result": None,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "completed_steps": completed_steps,
                "error": {"class": "runtime_exception", "message": "Malformed sandbox output"},
            }
        payload["completed_steps"] = completed_steps
        payload["exec_id"] = exec_id
        payload["routed_via"] = "sandboxed_execute"
        if payload.get("status") == "paused_for_steer":
            esid = explore_session_id or f"exp_{uuid.uuid4().hex[:10]}"
            self._explore_sessions[esid] = payload.pop("state", None)
            payload["explore_session_id"] = esid
            return payload
        if not payload.get("ok"):
            rtok = f"res_{uuid.uuid4().hex[:10]}"
            self._resume_tokens[rtok] = {
                "exec_id": exec_id,
                "session_id": self.session_id,
                "code_hash": code_hash,
                "expires_at": time.time() + 600,
            }
            payload["resume_token"] = rtok
        return payload
