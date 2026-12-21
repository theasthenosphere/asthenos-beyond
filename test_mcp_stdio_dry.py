"""End-to-End Subprocess Test for Dry P2.3 MCP Stdio Server + Schema Footprint Comparison."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path


SERVER = Path(__file__).parent / "mcp_stdio_server.py"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mcp_stdio_dry_") as tmpd:
        env = {
            "PATH": "/usr/bin:/bin",
            "ASTHENOS_RUNTIME": "antigravity",
            "ASTHENOS_SESSION_ID": "shadow_e2e",
            "ASTHENOS_WORKSPACE": str(Path(__file__).resolve().parent),
            "ASTHENOS_DRY_DB": str(Path(tmpd) / "shadow.db"),
            "ASTHENOS_DRY_LIVE_SAMIA": "1",
        }
        # Inherit XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS for systemd-run cgroup v2 inside execute()
        import os
        for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            if k in os.environ:
                env[k] = os.environ[k]

        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mem_search", "arguments": {"query": "crucible", "top_k": 3}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "ipc", "scope": "all"}}},
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "execute",
                    "arguments": {
                        "code": "m = mem.write_propose(title='mcp_e2e', content='shadow ok')\n"
                                "l = ipc.lock(resource='mcp_res')\n"
                                "p = ipc.post(channel='shadow', body='ok', resource='mcp_res', fencing_token=l['fencing_token'])\n"
                                "result({'m': m['id'], 'p': p['id']})"
                    },
                },
            },
        ]
        stdin_data = "\n".join(json.dumps(r) for r in reqs) + "\n"

        t0 = time.monotonic()
        proc = subprocess.run([sys.executable, str(SERVER)], input=stdin_data, capture_output=True, text=True, env=env, timeout=20)
        total_ms = round((time.monotonic() - t0) * 1000, 2)
        assert proc.returncode == 0, f"Server failed: {proc.stderr}"

        resps = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
        assert len(resps) == 5, resps

        tools = resps[1]["result"]["tools"]
        schema_bytes = len(json.dumps(tools).encode("utf-8"))

        mem_out = json.loads(resps[2]["result"]["content"][0]["text"])
        search_out = json.loads(resps[3]["result"]["content"][0]["text"])
        exec_out = json.loads(resps[4]["result"]["content"][0]["text"])

        assert mem_out["ok"] and len(mem_out["result"]["results"]) == 3, mem_out
        assert search_out["count"] >= 3, search_out
        assert exec_out["ok"] and exec_out["routed_via"] == "sandboxed_execute", exec_out

        print("=== P2.3 DRY MCP STDIO E2E ===")
        print(f"  Exposed tools:          {len(tools)} ({[t['name'] for t in tools]})")
        print(f"  Full tools/list JSON:   {schema_bytes} bytes (~{schema_bytes // 4} est tokens)")
        print(f"  Live mem_search hits:   {len(mem_out['result']['results'])} (backend={mem_out['result']['backend']})")
        print(f"  search('ipc') count:    {search_out['count']}")
        print(f"  execute() 3-step RPC:   ok={exec_out['ok']} routed_via={exec_out['routed_via']} steps={exec_out['completed_steps']}")
        print(f"  Full stdio session ms:  {total_ms} ms (spawn + init + list + live STAM/TIDE + bwrap/cgroup execute)")


if __name__ == "__main__":
    main()
