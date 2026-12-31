#!/usr/bin/env python3
"""Dry P2.3 MCP JSON-RPC 2.0 Stdio Server wrapping ParentMCPBroker (Shadow/Experimental)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from code_mode_mcp import STATIC_VERB_MENU, ParentMCPBroker
from asthenos_sdk import resolve_memory_dir, warm_samia_vector
import threading


TOOLS_DEF: List[Dict[str, Any]] = [
    {
        "name": "mem_search",
        "description": "Search STAM/TIDE memory nodes (narrow verb; supports hybrid, fast, shadow_geode, geode).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "top_k": {"type": "integer", "default": 5},
                "mode": {"type": "string", "enum": ["hybrid", "fast", "shadow_geode", "geode"], "default": "hybrid"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "mem_read",
        "description": "Read a single STAM/TIDE memory node by ID (narrow verb).",
        "inputSchema": {
            "type": "object",
            "properties": {"node_id": {"type": "string"}},
            "required": ["node_id"],
        },
    },
    {
        "name": "mem_recall_chain",
        "description": "Search and return top-k memory recall chain (narrow verb).",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "top_k": {"type": "integer", "default": 3}},
            "required": ["query"],
        },
    },
    {
        "name": "mem_write_propose",
        "description": "Propose a memory node write with idempotency key (narrow verb).",
        "inputSchema": {
            "type": "object",
            "properties": {"title": {"type": "string"}, "content": {"type": "string"}, "idempotency_key": {"type": "string"}},
            "required": ["title", "content"],
        },
    },
    {
        "name": "mem_get_mutation_status",
        "description": "Check idempotent mutation status (PENDING|COMMITTED|FAILED|UNKNOWN).",
        "inputSchema": {
            "type": "object",
            "properties": {"idempotency_key": {"type": "string"}},
            "required": ["idempotency_key"],
        },
    },
    {
        "name": "ipc_unread",
        "description": "Check unread agent-ipc messages (replaces bash collab.py status).",
        "inputSchema": {
            "type": "object",
            "properties": {"channel": {"type": "string", "default": "default"}},
        },
    },
    {
        "name": "ipc_post",
        "description": "Post an agent-ipc message with server-stamped runtime identity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string"},
                "body": {"type": "string"},
                "resource": {"type": "string"},
                "fencing_token": {"type": "integer"},
            },
            "required": ["channel", "body"],
        },
    },
    {
        "name": "distill",
        "description": "Extractive-first compression with provenance & out_id handle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "pattern": {"type": "string", "default": ""},
                "max_bytes": {"type": "integer", "default": 4096},
                "content_class": {"type": "string", "default": "general"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "search",
        "description": "Discover Asthenos SDK operations (manifest-filtered, max 8 results / ~2 KB).",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "scope": {"type": "string", "default": "all"}},
            "required": ["query"],
        },
    },
    {
        "name": "execute",
        "description": STATIC_VERB_MENU,
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "timeout_s": {"type": "integer", "default": 30},
                "explore_session_id": {"type": "string"},
            },
            "required": ["code"],
        },
    },
]

VERB_MAP = {
    "mem_search": "mem.search",
    "mem_read": "mem.read",
    "mem_recall_chain": "mem.recall_chain",
    "mem_write_propose": "mem.write_propose",
    "mem_get_mutation_status": "mem.get_mutation_status",
    "ipc_unread": "ipc.unread",
    "ipc_post": "ipc.post",
    "distill": "distill",
}


def use_live_stam_tide() -> bool:
    """Canonical setting, with the existing setting's exact legacy semantics."""
    current = os.environ.get("ASTHENOS_DRY_LIVE_STAM_TIDE")
    legacy = os.environ.get("ASTHENOS_DRY_LIVE_SAMIA")
    if current is not None and legacy is not None and (current == "1") != (legacy == "1"):
        raise ValueError("Conflicting live STAM/TIDE settings")
    return (current if current is not None else legacy if legacy is not None else "1") == "1"


def main() -> None:
    runtime = os.environ.get("ASTHENOS_RUNTIME", "antigravity")
    session_id = os.environ.get("ASTHENOS_SESSION_ID", f"shadow_{runtime}")
    ws = Path(os.environ.get("ASTHENOS_WORKSPACE", os.getcwd()))
    state_db = Path(os.environ.get("ASTHENOS_DRY_DB", "/tmp/asthenos_beyond/telemetry.db"))
    use_live = use_live_stam_tide()
    shadow_mode = os.environ.get("ASTHENOS_SHADOW_MODE", "0") == "1"

    broker = ParentMCPBroker(
        runtime=runtime,
        session_id=session_id,
        manifest_path=HERE / "manifest.json",
        workspace_root=ws,
        state_db=state_db,
        use_live_samia=use_live,
        use_live_ipc=False,
        shadow_mode=shadow_mode,
    )
    if use_live:
        threading.Thread(target=warm_samia_vector, args=(resolve_memory_dir(ws),), daemon=True).start()

    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        rid = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "asthenos-beyond", "version": "2.5.2"},
                },
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS_DEF}}
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            corr_id = args.pop("_correlation_id", None) if isinstance(args, dict) else None
            if name in VERB_MAP:
                out = broker.call_verb(VERB_MAP[name], args, source="verb")
                if corr_id:
                    out["correlation_id"] = corr_id
            elif name == "search":
                out = broker.search(args.get("query", ""), scope=args.get("scope", "all"))
            elif name == "execute":
                out = broker.execute(
                    args.get("code", ""),
                    timeout_s=int(args.get("timeout_s", 30)),
                    use_bwrap=True,
                    use_cgroup=True,
                    explore_session_id=args.get("explore_session_id"),
                )
            else:
                out = {"ok": False, "error": {"class": "sdk_signature", "message": f"Unknown tool: {name}"}}
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": json.dumps(out, default=str)}]},
            }
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
