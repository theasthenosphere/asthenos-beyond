"""In-process asthenos_sdk for Dry V2.5.2 (STAM/TIDE, IPC, FS, Distill, Idempotency, Fencing)."""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from asthenos_guard import (
    CanonicalRegistry,
    ExecutionAuthority,
    GuardError,
    ResolvedTarget,
    canonical_json_hash,
    resolve_beneath,
)
import geode_shadow


VERBATIM_CLASSES = {"audit_trail", "exact_test_output", "provenance_trace"}


class DryStateStore:
    """Thread-safe SQLite store for scratch, out_id handles, idempotency, fencing, and telemetry."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS scratch (
                    runtime TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY (runtime, session_id, key)
                );
                CREATE TABLE IF NOT EXISTS out_handles (
                    out_id TEXT PRIMARY KEY,
                    runtime TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_hash TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mutations (
                    idempotency_key TEXT PRIMARY KEY,
                    request_hash TEXT NOT NULL,
                    op TEXT NOT NULL,
                    state TEXT NOT NULL,
                    result_json TEXT,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ipc_fences (
                    resource TEXT PRIMARY KEY,
                    owner_runtime TEXT NOT NULL,
                    owner_session TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ipc_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    sender_runtime TEXT NOT NULL,
                    sender_session TEXT NOT NULL,
                    body TEXT NOT NULL,
                    read INTEGER NOT NULL DEFAULT 0,
                    ts REAL NOT NULL
                );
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
                CREATE TABLE IF NOT EXISTS shadow_geode_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    runtime TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    query_preview TEXT NOT NULL,
                    k INTEGER NOT NULL,
                    top1_agree INTEGER NOT NULL,
                    hybrid_geode_agree INTEGER NOT NULL,
                    overlap_at_k INTEGER NOT NULL,
                    geode_ms REAL NOT NULL,
                    minilm_ms REAL NOT NULL,
                    hybrid_top1 TEXT,
                    geode_top1 TEXT,
                    minilm_top1 TEXT,
                    lexical_top1 TEXT,
                    error TEXT
                );
                """
            )
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(telemetry)").fetchall()}
            if "bytes_in" not in cols:
                self._conn.execute("ALTER TABLE telemetry ADD COLUMN bytes_in INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

    def scratch_set(self, runtime: str, session_id: str, key: str, value: Any, ttl_s: int = 3600) -> Dict[str, Any]:
        exp = time.time() + ttl_s
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO scratch (runtime, session_id, key, value_json, expires_at) VALUES (?, ?, ?, ?, ?)",
                (runtime, session_id, key, json.dumps(value), exp),
            )
            self._conn.commit()
        return {"ok": True, "key": key, "expires_at": exp}

    def scratch_get(self, runtime: str, session_id: str, key: str) -> Any:
        with self._lock:
            row = self._conn.execute(
                "SELECT runtime, session_id, value_json, expires_at FROM scratch WHERE runtime=? AND session_id=? AND key=?",
                (runtime, session_id, key),
            ).fetchone()
        if not row:
            return None
        if time.time() > row["expires_at"]:
            raise GuardError("handle_expired", f"Scratch key {key!r} expired", failed_verb="mem.scratch_get")
        return json.loads(row["value_json"])

    def put_out_handle(self, runtime: str, session_id: str, content: str, source: str, ttl_s: int = 3600) -> str:
        out_id = f"out_{uuid.uuid4().hex[:12]}"
        sh = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
        exp = time.time() + ttl_s
        with self._lock:
            self._conn.execute(
                "INSERT INTO out_handles (out_id, runtime, session_id, content, source, source_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (out_id, runtime, session_id, content, source, sh, exp),
            )
            self._conn.commit()
        return out_id

    def read_slice(self, runtime: str, session_id: str, out_id: str, offset: int = 0, limit: int = 4096) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM out_handles WHERE out_id=?", (out_id,)).fetchone()
        if not row:
            raise GuardError("handle_expired", f"Unknown out_id: {out_id}", failed_verb="mem.read_slice")
        if row["runtime"] != runtime or row["session_id"] != session_id:
            raise GuardError("guard_denied", f"out_id {out_id} belongs to another principal/session", failed_verb="mem.read_slice", rule_id="ownership.out_id")
        if time.time() > row["expires_at"]:
            raise GuardError("handle_expired", f"out_id {out_id} expired", failed_verb="mem.read_slice")
        text = row["content"]
        chunk = text[offset : offset + limit]
        return {
            "out_id": out_id,
            "offset": offset,
            "limit": limit,
            "total_len": len(text),
            "source": row["source"],
            "source_hash": row["source_hash"],
            "content": chunk,
            "eof": (offset + limit) >= len(text),
        }

    def acquire_fence(self, resource: str, runtime: str, session_id: str, ttl_s: int = 60) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            row = self._conn.execute("SELECT * FROM ipc_fences WHERE resource=?", (resource,)).fetchone()
            if row and now <= row["expires_at"] and (row["owner_runtime"] != runtime or row["owner_session"] != session_id):
                raise GuardError("guard_denied", f"Resource {resource!r} locked by {row['owner_runtime']}", failed_verb="ipc.lock", rule_id="ipc.locked")
            new_gen = (row["generation"] + 1) if row else 1
            exp = now + ttl_s
            self._conn.execute(
                "INSERT OR REPLACE INTO ipc_fences (resource, owner_runtime, owner_session, generation, expires_at) VALUES (?, ?, ?, ?, ?)",
                (resource, runtime, session_id, new_gen, exp),
            )
            self._conn.commit()
        return {"resource": resource, "fencing_token": new_gen, "expires_at": exp}

    def check_fence(self, resource: str, fencing_token: int, runtime: str, session_id: str) -> None:
        now = time.time()
        with self._lock:
            row = self._conn.execute("SELECT * FROM ipc_fences WHERE resource=?", (resource,)).fetchone()
        if not row:
            raise GuardError("guard_denied", f"No active lock for {resource!r}", failed_verb="ipc.post", rule_id="ipc.no_lock")
        if fencing_token < row["generation"]:
            raise GuardError(
                "guard_denied",
                f"Stale fencing token {fencing_token} < current {row['generation']}",
                failed_verb="ipc.post",
                rule_id="ipc.stale_fence",
            )
        if now > row["expires_at"]:
            raise GuardError("handle_expired", f"Lock expired on {resource!r}", failed_verb="ipc.post", rule_id="ipc.lock_expired")
        if row["owner_runtime"] != runtime or row["owner_session"] != session_id:
            raise GuardError("guard_denied", f"Lock owned by {row['owner_runtime']}", failed_verb="ipc.post", rule_id="ipc.not_owner")

    def begin_mutation(self, idempotency_key: str, op: str, request_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM mutations WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if row:
                if row["request_hash"] != request_hash:
                    raise GuardError(
                        "guard_denied",
                        f"Idempotency key {idempotency_key!r} reused with altered arguments",
                        failed_verb=op,
                        rule_id="idempotency.mismatch",
                    )
                if row["state"] == "COMMITTED":
                    return {"cached": True, "state": "COMMITTED", "result": json.loads(row["result_json"] or "null")}
                if row["state"] == "UNKNOWN":
                    return {"cached": True, "state": "UNKNOWN", "result": None}
            self._conn.execute(
                "INSERT OR REPLACE INTO mutations (idempotency_key, request_hash, op, state, result_json, updated_at) VALUES (?, ?, ?, 'PENDING', NULL, ?)",
                (idempotency_key, request_hash, op, time.time()),
            )
            self._conn.commit()
        return None

    def finish_mutation(self, idempotency_key: str, state: str, result: Any = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE mutations SET state=?, result_json=?, updated_at=? WHERE idempotency_key=?",
                (state, json.dumps(result) if result is not None else None, time.time(), idempotency_key),
            )
            self._conn.commit()

    def get_mutation_status(self, idempotency_key: str) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM mutations WHERE idempotency_key=?", (idempotency_key,)).fetchone()
        if not row:
            return {"idempotency_key": idempotency_key, "state": "NOT_FOUND"}
        return {
            "idempotency_key": idempotency_key,
            "op": row["op"],
            "state": row["state"],
            "request_hash": row["request_hash"],
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
            "updated_at": row["updated_at"],
        }

    def log_telemetry(
        self,
        request_id: str,
        source: str,
        authority: ExecutionAuthority,
        op: str,
        duration_ms: float,
        bytes_out: int,
        ok: bool,
        error_class: Optional[str] = None,
        bytes_in: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO telemetry (ts, request_id, source, runtime, session_id, exec_id, op, duration_ms, bytes_in, bytes_out, ok, error_class) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (time.time(), request_id, source, authority.runtime, authority.session_id, authority.exec_id, op, duration_ms, bytes_in, bytes_out, 1 if ok else 0, error_class),
            )
            self._conn.commit()

    def log_shadow_geode(
        self,
        authority: ExecutionAuthority,
        query: str,
        k: int,
        top1_agree: bool,
        hybrid_geode_agree: bool,
        overlap_at_k: int,
        geode_ms: float,
        minilm_ms: float,
        hybrid_top1: Optional[str],
        geode_top1: Optional[str],
        minilm_top1: Optional[str],
        lexical_top1: Optional[str],
        error: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO shadow_geode_log (
                    ts, runtime, session_id, query_preview, k, top1_agree, hybrid_geode_agree,
                    overlap_at_k, geode_ms, minilm_ms, hybrid_top1, geode_top1, minilm_top1, lexical_top1, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    authority.runtime,
                    authority.session_id,
                    query[:120],
                    k,
                    1 if top1_agree else 0,
                    1 if hybrid_geode_agree else 0,
                    overlap_at_k,
                    round(geode_ms, 3),
                    round(minilm_ms, 3),
                    hybrid_top1,
                    geode_top1,
                    minilm_top1,
                    lexical_top1,
                    error,
                ),
            )
            self._conn.commit()


SAMIA_TOOLS_DIR = Path(os.environ.get(
    "ASTHENOS_MEMORY_TOOLS",
    str(Path.home() / ".local/share/asthenos/memory/tools"),
))
DEFAULT_MEMORY_DIR = Path(os.environ.get(
    "ASTHENOS_MEMORY_DIR",
    str(Path.home() / ".local/share/asthenos"),
))
COLLAB_PY = Path(os.environ.get(
    "ASTHENOS_COLLAB_PY",
    str(Path.home() / ".local/share/asthenos/agent_ipc/collab.py"),
))
_VECTOR_WARM_LOCK = threading.Lock()
_VECTOR_WARMED_MODES: set[str] = set()


def resolve_memory_dir(workspace_root: Path) -> Path:
    env_dir = os.environ.get("ASTHENOS_MEMORY_DIR")
    if env_dir and Path(env_dir).is_dir():
        return Path(env_dir)
    slug = str(workspace_root.resolve()).replace("/", "-")
    proj_mem = Path.home() / ".claude" / "projects" / slug / "memory"
    if proj_mem.is_dir():
        return proj_mem
    return DEFAULT_MEMORY_DIR


def _try_load_samia():
    """Lazily import samia.core.mcp_server from live Asthenosphere memory tools."""
    if SAMIA_TOOLS_DIR.is_dir() and str(SAMIA_TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(SAMIA_TOOLS_DIR))
    try:
        from samia.core import mcp_server as samia_mcp  # type: ignore
        return samia_mcp
    except Exception:
        return None


def _rrf_fuse(arms: List[tuple[str, List[Dict[str, Any]]]], top_k: int) -> List[Dict[str, Any]]:
    """Reciprocal Rank Fusion + provenance tracking across retrieval arms."""
    merged: Dict[str, Dict[str, Any]] = {}
    for arm_name, hlist in arms:
        for rank, item in enumerate(hlist or []):
            nid = str(item.get("node") or "")
            if not nid:
                continue
            rrf = 1.0 / (60.0 + rank)
            if nid not in merged:
                cp = dict(item)
                cp["via_arms"] = [arm_name]
                cp["rrf_score"] = rrf
                merged[nid] = cp
            else:
                if arm_name not in merged[nid]["via_arms"]:
                    merged[nid]["via_arms"].append(arm_name)
                merged[nid]["rrf_score"] += rrf
    fused = sorted(merged.values(), key=lambda x: x["rrf_score"], reverse=True)[:top_k]
    for it in fused:
        it["via"] = "+".join(it.pop("via_arms"))
        it["rrf_score"] = round(it["rrf_score"], 5)
    return fused


def warm_samia_vector(memory_dir: Path) -> None:
    """Thread-safe one-time warm-up of active vector embedder (GEODE C or STAM/TIDE MiniLM)."""
    gmode = geode_shadow.geode_mode()
    if gmode in _VECTOR_WARMED_MODES:
        return
    with _VECTOR_WARM_LOCK:
        if gmode in _VECTOR_WARMED_MODES:
            return
        geode_ready = geode_shadow.is_available() and geode_shadow.shadow_index_ready()
        if gmode == "primary" and geode_ready:
            geode_shadow.warm()
            _VECTOR_WARMED_MODES.add(gmode)
            return
        if gmode == "shadow" and geode_ready:
            geode_shadow.warm()
        samia = _try_load_samia()
        if samia is not None:
            try:
                samia.memory_search(memory_dir, "warmup", top_k=1, record_coactivation=False, include_vector=True)
            except Exception:
                pass
        _VECTOR_WARMED_MODES.add(gmode)


def register_dry_sdk(
    registry: CanonicalRegistry,
    store: DryStateStore,
    *,
    use_live_samia: bool = False,
    use_live_ipc: bool = False,
) -> None:
    """Register all Dry V2.5.2 SDK handlers on the CanonicalRegistry."""
    samia = _try_load_samia() if use_live_samia else None
    memory_dir = resolve_memory_dir(registry.workspace_root)
    dry_mem_nodes: Dict[str, Dict[str, Any]] = {}
    dry_ipc_msgs: List[Dict[str, Any]] = []

    def mem_search(auth: ExecutionAuthority, query: str, top_k: int = 5, mode: str = "hybrid") -> Dict[str, Any]:
        if samia is not None:
            if mode == "fast":
                raw = samia.memory_search(
                    memory_dir,
                    query,
                    top_k=top_k,
                    record_coactivation=False,
                    include_vector=False,
                )
                hits = raw.get("hits", raw) if isinstance(raw, dict) else raw
                return {"backend": "samia_live", "mode": "fast", "memory_dir": str(memory_dir), "results": (hits or [])[:top_k]}

            gmode = geode_shadow.geode_mode()
            if mode in ("geode", "shadow_geode"):
                eff_mode = mode
            elif mode == "hybrid":
                eff_mode = "geode" if gmode == "primary" else ("shadow_geode" if gmode == "shadow" else "hybrid")
            else:
                eff_mode = "hybrid"

            geode_ready = geode_shadow.is_available() and geode_shadow.shadow_index_ready()
            fallback_reason: Optional[str] = None
            if eff_mode == "geode" and not geode_ready:
                fallback_reason = "shadow_geode_unavailable"
                eff_mode = "hybrid"

            import concurrent.futures

            def _s1():
                r = samia.memory_search(memory_dir, query, top_k=top_k, record_coactivation=False, include_vector=False)
                return r.get("hits", r) if isinstance(r, dict) else (r or [])

            if eff_mode == "geode":
                geode_shadow.warm()

                def _s2_geode():
                    return geode_shadow.query_shadow_index(memory_dir, query, top_k=top_k)

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                    f1 = ex.submit(_s1)
                    f2 = ex.submit(_s2_geode)
                    h1, h2 = f1.result(), f2.result()

                fused = _rrf_fuse([("lexical_entity", h1), ("geode_c", h2)], top_k)
                return {
                    "backend": "samia_live+geode_c",
                    "mode": "geode_parallel",
                    "memory_dir": str(memory_dir),
                    "results": fused,
                }

            # Ensure vector embedder is warmed safely under lock before concurrent Stage 2
            warm_samia_vector(memory_dir)

            def _s2_minilm():
                t_a = time.perf_counter()
                r = samia.memory_search(memory_dir, query, top_k=top_k, record_coactivation=False, include_vector=True)
                hits = r.get("hits", r) if isinstance(r, dict) else (r or [])
                return hits, (time.perf_counter() - t_a) * 1000.0

            def _s2_shadow_geode():
                t_a = time.perf_counter()
                try:
                    hits = geode_shadow.query_shadow_index(memory_dir, query, top_k=top_k)
                    return hits, (time.perf_counter() - t_a) * 1000.0, None
                except Exception as exc:
                    return [], (time.perf_counter() - t_a) * 1000.0, str(exc)

            run_shadow = (eff_mode == "shadow_geode") and geode_ready
            with concurrent.futures.ThreadPoolExecutor(max_workers=3 if run_shadow else 2) as ex:
                f1 = ex.submit(_s1)
                f2 = ex.submit(_s2_minilm)
                f3 = ex.submit(_s2_shadow_geode) if run_shadow else None
                h1 = f1.result()
                h2, minilm_ms = f2.result()
                shadow_res = f3.result() if f3 is not None else None

            fused = _rrf_fuse([("lexical_entity", h1), ("vector", h2)], top_k)
            resp: Dict[str, Any] = {
                "backend": "samia_live",
                "mode": "hybrid_shadow_geode" if run_shadow else "hybrid_parallel",
                "memory_dir": str(memory_dir),
                "results": fused,
            }
            if fallback_reason:
                resp["fallback"] = fallback_reason
            if shadow_res is not None:
                ghits, geode_ms, gerr = shadow_res
                g_ids = [str(it.get("node") or "") for it in ghits]
                m_ids = [str(it.get("node") or "") for it in (h2 or [])[:top_k]]
                l_ids = [str(it.get("node") or "") for it in (h1 or [])[:top_k]]
                f_ids = [str(it.get("node") or "") for it in (fused or [])[:top_k]]
                top1_agree = bool(g_ids and m_ids and g_ids[0] == m_ids[0])
                hybrid_geode_agree = bool(g_ids and f_ids and g_ids[0] == f_ids[0])
                overlap_k = len(set(g_ids) & set(m_ids))
                shadow_meta = {
                    "top1_agree": top1_agree,
                    "hybrid_geode_agree": hybrid_geode_agree,
                    "overlap_at_k": overlap_k,
                    "k": top_k,
                    "geode_ms": round(geode_ms, 2),
                    "minilm_ms": round(minilm_ms, 2),
                    "geode_top_ids": g_ids,
                    "error": gerr,
                }
                resp["shadow_geode"] = shadow_meta
                try:
                    store.log_telemetry(
                        f"shadow_{uuid.uuid4().hex[:12]}",
                        "shadow",
                        auth,
                        "mem.search.shadow_geode",
                        round(geode_ms, 3),
                        len(json.dumps(shadow_meta)),
                        gerr is None,
                        gerr,
                        bytes_in=len(query.encode("utf-8")),
                    )
                    store.log_shadow_geode(
                        auth,
                        query,
                        top_k,
                        top1_agree,
                        hybrid_geode_agree,
                        overlap_k,
                        geode_ms,
                        minilm_ms,
                        f_ids[0] if f_ids else None,
                        g_ids[0] if g_ids else None,
                        m_ids[0] if m_ids else None,
                        l_ids[0] if l_ids else None,
                        gerr,
                    )
                except Exception:
                    pass
            return resp

        hits = [n for n in dry_mem_nodes.values() if query.lower() in json.dumps(n).lower()][:top_k]
        return {"backend": "dry_mem", "mode": mode, "results": hits}

    def mem_read(auth: ExecutionAuthority, node_id: str) -> Dict[str, Any]:
        if samia is not None:
            node = samia.memory_read_node(memory_dir, node_id)
            return {"backend": "samia_live", "memory_dir": str(memory_dir), "node": node}
        return {"backend": "dry_mem", "node": dry_mem_nodes.get(node_id)}

    def mem_recall_chain(auth: ExecutionAuthority, query: str, top_k: int = 3, mode: str = "fast") -> Dict[str, Any]:
        res = mem_search(auth, query=query, top_k=top_k, mode=mode)
        return {"query": query, "hits": res["results"], "backend": res["backend"], "mode": mode, "composite": True}

    def mem_write_propose(
        auth: ExecutionAuthority,
        title: str,
        content: str,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        ikey = idempotency_key or f"{auth.exec_id}:mem.write_propose:{canonical_json_hash({'title': title, 'content': content})[:12]}"
        rhash = canonical_json_hash({"title": title, "content": content})
        prev = store.begin_mutation(ikey, "mem.write_propose", rhash)
        if prev is not None:
            return prev
        nid = f"prop_{canonical_json_hash({'t': title, 'c': content})[:10]}"
        dry_mem_nodes[nid] = {"id": nid, "title": title, "content": content, "status": "proposed", "author_runtime": auth.runtime}
        out = {"id": nid, "status": "proposed", "idempotency_key": ikey}
        store.finish_mutation(ikey, "COMMITTED", out)
        return out

    def mem_write_authoritative(auth: ExecutionAuthority, node_id: str) -> Dict[str, Any]:
        node = dry_mem_nodes.get(node_id)
        if not node:
            raise GuardError("sdk_arg", f"Unknown node_id: {node_id}", failed_verb="mem.write_authoritative")
        node["status"] = "authoritative"
        return {"id": node_id, "status": "authoritative"}

    def mem_scratch_set(auth: ExecutionAuthority, key: str, value: Any, ttl_s: int = 3600) -> Dict[str, Any]:
        return store.scratch_set(auth.runtime, auth.session_id, key, value, ttl_s=ttl_s)

    def mem_scratch_get(auth: ExecutionAuthority, key: str) -> Any:
        return store.scratch_get(auth.runtime, auth.session_id, key)

    def mem_read_slice(auth: ExecutionAuthority, out_id: str, offset: int = 0, limit: int = 4096) -> Dict[str, Any]:
        return store.read_slice(auth.runtime, auth.session_id, out_id, offset=offset, limit=limit)

    def mem_get_mutation_status(auth: ExecutionAuthority, idempotency_key: str) -> Dict[str, Any]:
        return store.get_mutation_status(idempotency_key)

    def ipc_unread(auth: ExecutionAuthority, channel: str = "default") -> Dict[str, Any]:
        if use_live_ipc and COLLAB_PY.exists():
            proc = subprocess.run(
                [sys.executable, str(COLLAB_PY), "status"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return {"backend": "collab_live", "channel": channel, "raw_status": proc.stdout.strip(), "returncode": proc.returncode}
        with store._lock:
            rows = store._conn.execute(
                "SELECT id, channel, sender_runtime, sender_session, body, read, ts FROM ipc_messages WHERE channel=? AND read=0 ORDER BY id ASC",
                (channel,),
            ).fetchall()
        msgs = [dict(r) for r in rows]
        return {"backend": "sqlite_ipc", "channel": channel, "unread_count": len(msgs), "messages": msgs}

    def ipc_read(auth: ExecutionAuthority, channel: str = "default", limit: int = 20) -> Dict[str, Any]:
        with store._lock:
            rows = store._conn.execute(
                "SELECT id, channel, sender_runtime, sender_session, body, read, ts FROM ipc_messages WHERE channel=? ORDER BY id DESC LIMIT ?",
                (channel, limit),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                store._conn.execute(
                    f"UPDATE ipc_messages SET read=1 WHERE id IN ({','.join('?' for _ in ids)})",
                    ids,
                )
                store._conn.commit()
        msgs = [dict(r) for r in reversed(rows)]
        return {"channel": channel, "messages": msgs}

    def ipc_lock(auth: ExecutionAuthority, resource: str, ttl_s: int = 60) -> Dict[str, Any]:
        return store.acquire_fence(resource, auth.runtime, auth.session_id, ttl_s=ttl_s)

    def ipc_post(
        auth: ExecutionAuthority,
        channel: str,
        body: str,
        fencing_token: Optional[int] = None,
        resource: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if resource is not None:
            if fencing_token is None:
                raise GuardError("guard_denied", "fencing_token required when posting to locked resource", failed_verb="ipc.post", rule_id="ipc.fence_required")
            store.check_fence(resource, fencing_token, auth.runtime, auth.session_id)
        ikey = idempotency_key or f"{auth.exec_id}:ipc.post:{canonical_json_hash({'channel': channel, 'body': body})[:12]}"
        rhash = canonical_json_hash({"channel": channel, "body": body, "resource": resource})
        prev = store.begin_mutation(ikey, "ipc.post", rhash)
        if prev is not None:
            return prev
        ts_now = time.time()
        with store._lock:
            cur = store._conn.execute(
                "INSERT INTO ipc_messages (channel, sender_runtime, sender_session, body, read, ts) VALUES (?, ?, ?, ?, 0, ?)",
                (channel, auth.runtime, auth.session_id, body, ts_now),
            )
            store._conn.commit()
            msg_id = cur.lastrowid
        msg = {
            "id": msg_id,
            "channel": channel,
            "sender_runtime": auth.runtime,  # server-stamped, never client-supplied
            "sender_session": auth.session_id,
            "body": body,
            "read": False,
            "ts": ts_now,
        }
        store.finish_mutation(ikey, "COMMITTED", msg)
        return msg

    def fs_read(auth: ExecutionAuthority, path: str, _resolved: ResolvedTarget, max_bytes: int = 65536) -> Dict[str, Any]:
        data = _resolved.resolved_path.read_text(encoding="utf-8", errors="replace")
        return {
            "path": str(_resolved.resolved_path),
            "sha256": _resolved.content_hash,
            "truncated": len(data) > max_bytes,
            "content": data[:max_bytes],
        }

    def _read_line_slice(
        resolved: ResolvedTarget,
        start_line: int = 1,
        end_line: int = 150,
        max_bytes: int = 16384,
    ) -> Dict[str, Any]:
        if not resolved.resolved_path.is_file():
            raise GuardError("sdk_arg", f"Not a file: {resolved.resolved_path}", failed_verb="fs.read_slice", rule_id="fs.not_file")
        text = resolved.resolved_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        total = len(lines)
        s = max(1, int(start_line))
        e = min(total, max(s, int(end_line))) if total else 0
        chunk = "\n".join(lines[s - 1 : e]) if total and s <= e else ""
        truncated = len(chunk) > max_bytes
        return {
            "path": str(resolved.resolved_path),
            "sha256": resolved.content_hash,
            "start_line": s,
            "end_line": e,
            "total_lines": total,
            "truncated": truncated,
            "content": chunk[:max_bytes],
        }

    def fs_read_slice(
        auth: ExecutionAuthority,
        path: str,
        _resolved: ResolvedTarget,
        start_line: int = 1,
        end_line: int = 150,
        max_bytes: int = 16384,
    ) -> Dict[str, Any]:
        return _read_line_slice(_resolved, start_line=start_line, end_line=end_line, max_bytes=max_bytes)

    def fs_outline(
        auth: ExecutionAuthority,
        path: str,
        _resolved: ResolvedTarget,
        max_items: int = 80,
    ) -> Dict[str, Any]:
        target = _resolved.resolved_path
        if not target.is_file():
            raise GuardError("sdk_arg", f"Not a file: {target}", failed_verb="fs.outline", rule_id="fs.not_file")
        text = target.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        items: List[Dict[str, Any]] = []
        if target.suffix == ".py":
            try:
                tree = ast.parse(text)
                def _walk(body: List[ast.stmt], prefix: str = "") -> None:
                    for node in body:
                        if isinstance(node, ast.ClassDef):
                            bases = [ast.unparse(b) for b in node.bases] if node.bases else []
                            sig = f"{prefix}class {node.name}({', '.join(bases)})" if bases else f"{prefix}class {node.name}"
                            items.append({"line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno), "kind": "class", "sig": sig})
                            _walk(node.body, prefix=prefix + "  ")
                        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            args_s = ", ".join(a.arg for a in node.args.args)
                            kw = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                            items.append({"line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno), "kind": "fn", "sig": f"{prefix}{kw} {node.name}({args_s})"})
                _walk(tree.body)
            except SyntaxError:
                pass
        if not items:
            pat = re.compile(r"^(#{1,4}\s+.+|(?:export\s+)?(?:async\s+)?(?:function|class)\s+\w+|(?:pub\s+)?(?:fn|struct|enum|impl|trait)\s+\w+|(?:static\s+)?[A-Za-z_][\w\s\*]*\s+[A-Za-z_]\w*\s*\([^;]*\)\s*\{?)")
            for lno, raw in enumerate(lines, 1):
                s = raw.strip()
                if not s or s.startswith(("//", "#", "/*", "*")) and not s.startswith("#"):
                    if not (target.suffix == ".md" and s.startswith("#")):
                        continue
                m = pat.match(s if target.suffix == ".md" else raw)
                if m:
                    items.append({"line": lno, "end_line": lno, "kind": "heading" if s.startswith("#") else "sym", "sig": s[:120]})
        cap = max(1, int(max_items))
        return {
            "path": str(target),
            "sha256": _resolved.content_hash,
            "total_lines": len(lines),
            "total_items": len(items),
            "truncated": len(items) > cap,
            "items": items[:cap],
        }

    def fs_read_many(
        auth: ExecutionAuthority,
        specs: List[Any],
        default_max_lines: int = 120,
        max_total_bytes: int = 24576,
    ) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        used = 0
        budget = max(1024, int(max_total_bytes))
        for raw_spec in specs[:10]:
            spec = {"path": raw_spec} if isinstance(raw_spec, str) else dict(raw_spec or {})
            sp = str(spec.get("path", "")).strip()
            if not sp:
                continue
            rem = budget - used
            if rem <= 0:
                results.append({"path": sp, "truncated": True, "error": "batch_byte_budget_exhausted"})
                break
            rt = resolve_beneath(registry.workspace_root, sp)
            if not rt.resolved_path.is_file():
                results.append({"path": str(rt.resolved_path), "error": "not_a_file"})
                continue
            s_line = int(spec.get("start_line", 1))
            e_line = int(spec.get("end_line", s_line + int(default_max_lines) - 1))
            sl = _read_line_slice(rt, start_line=s_line, end_line=e_line, max_bytes=rem)
            used += len(sl["content"].encode("utf-8", errors="replace"))
            results.append(sl)
        return {"count": len(results), "bytes_used": used, "files": results}

    def fs_list_compact(
        auth: ExecutionAuthority,
        path: str = ".",
        glob: str = "*",
        max_entries: int = 50,
        recursive: bool = False,
        sort_by: str = "mtime",
        max_depth: Optional[int] = None,
        _resolved: Optional[ResolvedTarget] = None,
    ) -> Dict[str, Any]:
        rt = _resolved if _resolved is not None else resolve_beneath(registry.workspace_root, path)
        target = rt.resolved_path
        if not target.exists():
            raise GuardError("sdk_arg", f"Path does not exist: {target}", failed_verb="fs.list_compact", rule_id="fs.missing")
        if target.is_file():
            st = target.stat()
            return {"path": str(target), "total": 1, "truncated": False, "entries": [{"name": target.name, "kind": "f", "bytes": st.st_size}]}
        skip_dirs = {".git", "__pycache__", "node_modules", ".pytest_cache", ".ruff_cache"}
        items = []
        depth_cap = int(max_depth) if max_depth is not None else None
        use_rglob = recursive if depth_cap is None else (depth_cap > 1)
        it = target.rglob(glob) if use_rglob else target.glob(glob)
        for p in it:
            try:
                rel_p = p.relative_to(target)
                if depth_cap is not None and len(rel_p.parts) > depth_cap:
                    continue
                if any(part in skip_dirs for part in rel_p.parts):
                    continue
                if p.is_symlink():
                    continue
                st = p.lstat()
                items.append((st.st_mtime, str(rel_p), "d" if p.is_dir() else "f", st.st_size))
            except OSError:
                continue
        if sort_by == "name":
            items.sort(key=lambda x: x[1])
        else:
            items.sort(key=lambda x: (-x[0], x[1]))
        cap = max(1, int(max_entries))
        kept = [{"name": n, "kind": k, "bytes": b} for _, n, k, b in items[:cap]]
        return {"path": str(target), "total": len(items), "truncated": len(items) > cap, "entries": kept}

    def fs_grep_compact(
        auth: ExecutionAuthority,
        pattern: str,
        path: str = ".",
        glob: str = "*",
        max_matches: int = 30,
        max_line_chars: int = 160,
        _resolved: Optional[ResolvedTarget] = None,
    ) -> Dict[str, Any]:
        rt = _resolved if _resolved is not None else resolve_beneath(registry.workspace_root, path)
        target = rt.resolved_path
        if not target.exists():
            raise GuardError("sdk_arg", f"Path does not exist: {target}", failed_verb="fs.grep_compact", rule_id="fs.missing")
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise GuardError("sdk_arg", f"Invalid regex: {exc}", failed_verb="fs.grep_compact", rule_id="fs.bad_regex")

        skip_dirs = {".git", "__pycache__", "node_modules", ".pytest_cache", ".ruff_cache"}
        cap = max(1, int(max_matches))
        c_cap = max(32, int(max_line_chars))
        files = [target] if target.is_file() else sorted(target.rglob(glob))
        matches: List[Dict[str, Any]] = []
        truncated = False
        for fp in files:
            if not fp.is_file() or fp.is_symlink():
                continue
            try:
                rel = fp.relative_to(target) if target.is_dir() else Path(fp.name)
                if any(part in skip_dirs for part in rel.parts):
                    continue
                if fp.stat().st_size > 2_000_000:
                    continue
                raw = fp.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            for lno, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    snippet = line.strip()
                    if len(snippet) > c_cap:
                        snippet = snippet[: c_cap - 3] + "..."
                    matches.append({"file": str(rel), "line": lno, "text": snippet})
                    if len(matches) >= cap:
                        truncated = True
                        break
            if truncated:
                break
        return {"path": str(target), "pattern": pattern, "matches": matches, "truncated": truncated}

    def fs_diff(auth: ExecutionAuthority, path: str, new_content: str, _resolved: ResolvedTarget) -> Dict[str, Any]:
        old = _resolved.resolved_path.read_text(encoding="utf-8", errors="replace") if _resolved.resolved_path.exists() else ""
        diff = "".join(difflib.unified_diff(old.splitlines(True), new_content.splitlines(True), fromfile=path, tofile=path))
        return {"path": str(_resolved.resolved_path), "sha256": _resolved.content_hash, "diff": diff}

    def fs_apply(
        auth: ExecutionAuthority,
        path: str,
        new_content: str,
        expected_sha256: str,
        _resolved: ResolvedTarget,
        create_if_missing: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if _resolved.content_hash != expected_sha256:
            raise GuardError(
                "guard_denied",
                f"Content hash precondition failed: expected {expected_sha256}, actual {_resolved.content_hash}",
                failed_verb="fs.apply",
                rule_id="fs.hash_precondition",
            )
        ikey = idempotency_key or f"{auth.exec_id}:fs.apply:{canonical_json_hash({'p': str(_resolved.resolved_path), 'h': expected_sha256})[:12]}"
        rhash = canonical_json_hash({"path": str(_resolved.resolved_path), "new_content": new_content, "expected_sha256": expected_sha256})
        prev = store.begin_mutation(ikey, "fs.apply", rhash)
        if prev is not None:
            return prev

        parent = _resolved.resolved_path.parent
        fd, tmp_name = tempfile.mkstemp(prefix=".asthenos_tmp_", dir=str(parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(new_content)
            os.replace(tmp_name, _resolved.resolved_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            store.finish_mutation(ikey, "UNKNOWN", None)
            raise
        new_hash = hashlib.sha256(new_content.encode("utf-8")).hexdigest()
        res = {"path": str(_resolved.resolved_path), "new_sha256": new_hash, "idempotency_key": ikey}
        store.finish_mutation(ikey, "COMMITTED", res)
        return res

    def fs_verify(auth: ExecutionAuthority, path: str, expected_sha256: str, _resolved: ResolvedTarget) -> Dict[str, Any]:
        return {"path": str(_resolved.resolved_path), "matches": _resolved.content_hash == expected_sha256, "actual_sha256": _resolved.content_hash}

    def distill_fn(
        auth: ExecutionAuthority,
        text: str,
        pattern: str = "",
        max_bytes: int = 4096,
        content_class: str = "general",
        source: str = "tool_output",
        source_trust: str = "untrusted",
    ) -> Dict[str, Any]:
        sh = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        if content_class in VERBATIM_CLASSES:
            out_id = store.put_out_handle(auth.runtime, auth.session_id, text, source=source) if len(text) > max_bytes else None
            return {
                "verbatim": True,
                "content_class": content_class,
                "extracted": [{"text": text[:max_bytes], "source": source, "source_hash": sh, "source_trust": source_trust, "offsets": [0, min(len(text), max_bytes)]}],
                "interpretation": None,
                "truncated": len(text) > max_bytes,
                "out_id": out_id,
            }
        lines = text.splitlines()
        matched = []
        if pattern:
            rx = re.compile(pattern, re.IGNORECASE)
            sev_rank = {"FATAL": 0, "CRITICAL": 1, "ERROR": 2, "WARN": 3}
            for idx, ln in enumerate(lines, 1):
                if rx.search(ln):
                    rank = 4
                    up = ln.upper()
                    for tok, r in sev_rank.items():
                        if tok in up:
                            rank = min(rank, r)
                    matched.append({"line": idx, "rank": rank, "text": ln, "source": source, "source_hash": sh, "source_trust": source_trust})
            # Priority-ordered when budget-constrained, preserving line order within equal severity
            matched.sort(key=lambda item: (item["rank"], item["line"]))
        elif content_class == "training_log":
            err_rx = re.compile(r"FATAL|CRITICAL|ERROR|Traceback|Exception|CUDA out of memory|RuntimeError")
            mile_rx = re.compile(
                r"Epoch\s+\d+|eval\s+@|\[GROW\]\s+(?:arm=|eval|protect|integrity|p\d)|\[GES\]|\[GEODE|peak_gpu_mem|wall_s|tokens_per_s|promotion_verdict|SUMMARY"
            )
            n_lines = len(lines)
            for idx, ln in enumerate(lines, 1):
                if err_rx.search(ln):
                    rank = 0
                elif idx <= 5 or idx > n_lines - 5:
                    rank = 1
                elif mile_rx.search(ln):
                    rank = 2
                else:
                    continue
                matched.append({"line": idx, "rank": rank, "text": ln, "source": source, "source_hash": sh, "source_trust": source_trust})
            # Prioritize errors (0), head/tail anchors (1), then LATEST milestones (2, reverse line order)
            matched.sort(key=lambda item: (item["rank"], -item["line"] if item["rank"] == 2 else item["line"]))
        else:
            head = [{"line": i + 1, "text": lines[i], "source": source, "source_hash": sh, "source_trust": source_trust} for i in range(min(20, len(lines)))]
            tail = [{"line": i + 1, "text": lines[i], "source": source, "source_hash": sh, "source_trust": source_trust} for i in range(max(20, len(lines) - 20), len(lines))]
            matched = head + (tail if len(lines) > 20 else [])

        # Enforce max_bytes cap
        kept = []
        total = 0
        truncated = False
        for item in matched:
            b = len(item["text"].encode("utf-8")) + 32
            if total + b > max_bytes:
                truncated = True
                break
            kept.append(item)
            total += b
        if content_class == "training_log" and not pattern:
            kept.sort(key=lambda item: item["line"])
        out_id = store.put_out_handle(auth.runtime, auth.session_id, text, source=source) if (truncated or len(text) > max_bytes) else None
        return {
            "verbatim": False,
            "content_class": content_class,
            "extracted": kept,
            "interpretation": None,
            "model_version": None,
            "truncated": truncated or (len(text) > max_bytes),
            "out_id": out_id,
        }

    def devtools_ast_grep(auth: ExecutionAuthority, pattern: str, path: str = ".") -> Dict[str, Any]:
        return {"tool": "ast-grep", "profile": "static_read", "pattern": pattern, "path": path, "matches": []}

    def devtools_semgrep(auth: ExecutionAuthority, config: str, path: str = ".") -> Dict[str, Any]:
        return {"tool": "semgrep", "profile": "host_subprocess_repo_config", "config": config, "path": path, "findings": []}

    registry.register("mem.search", mem_search)
    registry.register("mem.read", mem_read)
    registry.register("mem.recall_chain", mem_recall_chain)
    registry.register("mem.write_propose", mem_write_propose)
    registry.register("mem.write_authoritative", mem_write_authoritative)
    registry.register("mem.scratch_set", mem_scratch_set)
    registry.register("mem.scratch_get", mem_scratch_get)
    registry.register("mem.read_slice", mem_read_slice)
    registry.register("mem.get_mutation_status", mem_get_mutation_status)
    registry.register("ipc.unread", ipc_unread)
    registry.register("ipc.read", ipc_read)
    registry.register("ipc.lock", ipc_lock)
    registry.register("ipc.post", ipc_post)
    registry.register("fs.read", fs_read)
    registry.register("fs.read_slice", fs_read_slice)
    registry.register("fs.outline", fs_outline)
    registry.register("fs.read_many", fs_read_many)
    registry.register("fs.list_compact", fs_list_compact)
    registry.register("fs.grep_compact", fs_grep_compact)
    registry.register("fs.diff", fs_diff)
    registry.register("fs.apply", fs_apply)
    registry.register("fs.verify", fs_verify)
    registry.register("distill", distill_fn)
    registry.register("devtools.ast_grep", devtools_ast_grep)
    registry.register("devtools.semgrep", devtools_semgrep)
