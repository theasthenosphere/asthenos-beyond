"""Dry Hot asthenos-daemon (P3.1 + P4.1 Pulse) over $XDG_RUNTIME_DIR/asthenos_dry/daemon.sock."""
from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

from asthenos_guard import CanonicalRegistry, ExecutionAuthority, GuardError
from asthenos_sdk import DryStateStore, register_dry_sdk


DAEMON_PROTOCOL_VERSION = "2.5.2-dry"


class AsthenosDryDaemon:
    """Single shared Unix-socket JSON-RPC daemon holding warm STAM/TIDE + state."""

    def __init__(
        self,
        sock_path: Path,
        manifest_path: Path,
        workspace_root: Path,
        state_db: Path,
        *,
        use_live_samia: bool = True,
        use_live_ipc: bool = False,
    ) -> None:
        self.sock_path = sock_path
        self.sock_dir = sock_path.parent
        self.sock_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sock_dir, 0o700)

        self.registry = CanonicalRegistry(manifest_path, workspace_root)
        self.store = DryStateStore(state_db)
        register_dry_sdk(self.registry, self.store, use_live_samia=use_live_samia, use_live_ipc=use_live_ipc)

        self._write_lock = threading.Lock()
        # Parent-brokered bootstrap credentials: token -> runtime
        self._broker_tokens: Dict[str, str] = {}
        self._server_sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.generation = int(time.time())

    def mint_broker_credential(self, runtime: str) -> str:
        tok = f"brk_{runtime}_{secrets.token_hex(16)}"
        self._broker_tokens[tok] = runtime
        return tok

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(32)
        srv.settimeout(0.2)
        self._server_sock = srv
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except Exception:
                pass

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        with conn, conn.makefile("r", encoding="utf-8") as sr, conn.makefile("w", encoding="utf-8") as sw:
            for line in sr:
                if not line.strip():
                    continue
                try:
                    req = json.loads(line)
                    resp = self._dispatch_rpc(req)
                except Exception as exc:
                    resp = {"ok": False, "error": {"class": "runtime_exception", "message": str(exc)}}
                sw.write(json.dumps(resp, default=str) + "\n")
                sw.flush()

    def _dispatch_rpc(self, req: Dict[str, Any]) -> Dict[str, Any]:
        # 1. Fail-closed version handshake
        proto = req.get("protocol_version")
        if proto != DAEMON_PROTOCOL_VERSION:
            return {
                "ok": False,
                "error": {
                    "class": "guard_denied",
                    "rule_id": "daemon.version_mismatch",
                    "message": f"Fail-closed version mismatch: client={proto!r} != daemon={DAEMON_PROTOCOL_VERSION!r}",
                },
            }

        # 2. Authenticate parent broker credential (closes same-UID SO_PEERCRED spoofing)
        broker_tok = req.get("broker_token", "")
        authed_runtime = self._broker_tokens.get(broker_tok)
        if not authed_runtime:
            return {
                "ok": False,
                "error": {"class": "guard_denied", "rule_id": "daemon.unauthenticated_broker", "message": "Invalid broker credential"},
            }
        if req.get("runtime") and req.get("runtime") != authed_runtime:
            return {
                "ok": False,
                "error": {"class": "guard_denied", "rule_id": "daemon.runtime_spoof", "message": "Runtime claim does not match broker token"},
            }

        session_id = req.get("session_id", "default")
        exec_id = req.get("exec_id", "exec_daemon")
        method = req.get("method", "call")
        args = req.get("args", {})

        rt_cfg = self.registry.manifest["runtimes"].get(authed_runtime, {})
        max_idx = ["ordinary_read", "sensitive_read", "reversible_edit", "destructive", "external", "irreversible"].index(
            rt_cfg.get("max_impact_without_approval", "ordinary_read")
        )
        impacts = ["ordinary_read", "sensitive_read", "reversible_edit", "destructive", "external", "irreversible"][: max_idx + 1]
        auth = ExecutionAuthority(
            runtime=authed_runtime,
            session_id=session_id,
            exec_id=exec_id,
            allowed_operations=None,
            resource_scope=[str(self.registry.workspace_root)],
            impact_classes=impacts,
            policy_version=self.registry.policy_version,
            expires_at=time.time() + 60,
        )

        if method == "pulse":
            t0 = time.monotonic()
            q = args.get("query", "")
            hits = []
            if q.strip():
                res = self.registry.authorize_and_dispatch(auth, "verb", "mem.search", {"query": q, "top_k": 3, "mode": "fast"})
                hits = res.get("results", [])
            ipc = self.registry.authorize_and_dispatch(auth, "verb", "ipc.unread", {"channel": "default"})
            dur_ms = round((time.monotonic() - t0) * 1000, 3)
            return {
                "ok": True,
                "daemon_gen": self.generation,
                "pulse_latency_ms": dur_ms,
                "pulse": {
                    "freshness_ts": time.time(),
                    "source_watermark": "stem_tide_live" if hits else "empty",
                    "memory_hits": hits,
                    "ipc_unread": ipc.get("unread_count", 0),
                },
            }

        op = req.get("op", "")
        is_write = self.registry.manifest["operations"].get(op, {}).get("writable", False)
        try:
            if is_write:
                with self._write_lock:
                    res = self.registry.authorize_and_dispatch(auth, "verb", op, args)
            else:
                res = self.registry.authorize_and_dispatch(auth, "verb", op, args)
            return {"ok": True, "daemon_gen": self.generation, "result": res}
        except GuardError as ge:
            return {"ok": False, "daemon_gen": self.generation, "error": ge.to_dict()}


def daemon_rpc(sock_path: Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(str(sock_path))
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf.decode("utf-8"))
