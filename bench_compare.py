"""Head-to-Head Dry Comparison: Normal Tool Surface vs. Dry V2 Hybrid Surface."""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path

from code_mode_mcp import STATIC_VERB_MENU, ParentMCPBroker


MANIFEST = Path(__file__).parent / "manifest.json"
import os

COLLAB = os.environ.get(
    "ASTHENOS_COLLAB_PY",
    str(Path.home() / ".local/share/asthenos/agent_ipc/collab.py"),
)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="codemode_bench_") as tmpd:
        root = Path(tmpd) / "ws"
        root.mkdir()
        db = Path(tmpd) / "state.db"
        broker = ParentMCPBroker("antigravity", "bench_1", MANIFEST, root, db, use_live_samia=False)

        # 1. Prompt / Schema footprint comparison
        agents_md = Path(os.environ.get(
            "ASTHENOS_AGENTS_MD",
            str(Path.home() / ".config/asthenos/AGENTS.md"),
        ))
        raw_agents_sz = agents_md.stat().st_size if agents_md.is_file() else 0
        v2_menu_sz = len(STATIC_VERB_MENU.encode("utf-8"))
        print("=== 1. PROMPT / SCHEMA FOOTPRINT ===")
        print(f"  Normal AGENTS.md:       {raw_agents_sz:6d} bytes (~{raw_agents_sz // 4} tokens)")
        print(f"  V2 Static Verb Menu:    {v2_menu_sz:6d} bytes (~{v2_menu_sz // 4} tokens)")

        # 2. Single narrow IPC check: subprocess collab.py (Normal) vs broker narrow verb (V2)
        t0 = time.monotonic()
        subprocess.run(["python3", COLLAB, "status"], capture_output=True, text=True)
        normal_ipc_ms = (time.monotonic() - t0) * 1000

        t0 = time.monotonic()
        broker.call_verb("ipc.unread", {"channel": "default"})
        v2_ipc_ms = (time.monotonic() - t0) * 1000

        print("\n=== 2. SINGLE-CALL LATENCY (IPC status/unread) ===")
        print(f"  Normal (subprocess collab.py): {normal_ipc_ms:7.2f} ms")
        print(f"  V2 (narrow verb in-process):   {v2_ipc_ms:7.2f} ms")

        # 3. 4-step chained workflow inside sandboxed execute() (bwrap + cgroup v2)
        script = """
m1 = mem.write_propose(title="bench", content="hello world")
m2 = mem.recall_chain(query="hello")
l1 = ipc.lock(resource="bench_res")
p1 = ipc.post(channel="bench", body="done", resource="bench_res", fencing_token=l1["fencing_token"])
result({"m1": m1["id"], "hits": len(m2["hits"]), "post_id": p1["id"]})
"""
        t0 = time.monotonic()
        exec_res = broker.execute(script, use_bwrap=True, use_cgroup=True)
        exec_ms = (time.monotonic() - t0) * 1000
        print("\n=== 3. 4-STEP CHAINED WORKFLOW (1 LLM turn via execute + bwrap + cgroup v2) ===")
        print(f"  execute() ok={exec_res['ok']} in {exec_ms:.2f} ms | steps={exec_res.get('completed_steps')}")

        # 4. Distill bandwidth compression on 100 KB noisy log
        noisy = "\n".join(
            [f"INFO line {i}: normal heartbeat ok" if i % 500 != 0 else f"ERROR line {i}: Crucible parity mismatch at row {i}" for i in range(2500)]
        )
        t0 = time.monotonic()
        d_res = broker.call_verb("distill", {"text": noisy, "pattern": "ERROR|Crucible", "max_bytes": 4096})
        distill_ms = (time.monotonic() - t0) * 1000
        d_bytes = len(json.dumps(d_res["result"]))
        print("\n=== 4. CONTEXT BANDWIDTH COMPRESSION (distill) ===")
        print(f"  Raw log size:      {len(noisy):6d} bytes")
        print(f"  Distilled JSON:    {d_bytes:6d} bytes ({100.0 * d_bytes / len(noisy):.1f}% of raw) in {distill_ms:.2f} ms")

        # 5. Deterministic fast-path for trivial execute() + Live STAM/TIDE shadow check
        t0 = time.monotonic()
        fp_res = broker.execute("ipc.unread(channel='default')")
        fp_ms = (time.monotonic() - t0) * 1000
        print("\n=== 5. DETERMINISTIC ROUTER (1-call execute() -> in-process fast-path) ===")
        print(f"  routed_via={fp_res.get('routed_via')} ok={fp_res['ok']} in {fp_ms:.2f} ms")

        live_broker = ParentMCPBroker("antigravity", "bench_live", MANIFEST, root, db, use_live_samia=True, use_live_ipc=True)
        t0 = time.monotonic()
        live_mem1 = live_broker.call_verb("mem.search", {"query": "crucible", "top_k": 3})
        cold_ms = (time.monotonic() - t0) * 1000
        t0 = time.monotonic()
        # Historical query retained for comparable benchmark results.
        live_mem2 = live_broker.call_verb("mem.search", {"query": "ubeloer", "top_k": 3})
        warm_ms = (time.monotonic() - t0) * 1000
        print("\n=== 6. LIVE STAM/TIDE SHADOW CALL (cold vs warm mem.search top_k=3) ===")
        print(f"  cold: ok={live_mem1['ok']} hits={len(live_mem1['result'].get('results', []))} in {cold_ms:.2f} ms")
        print(f"  warm: ok={live_mem2['ok']} hits={len(live_mem2['result'].get('results', []))} in {warm_ms:.2f} ms")

        t0 = time.monotonic()
        live_ipc = live_broker.call_verb("ipc.unread", {"channel": "default"})
        live_ipc_ms = (time.monotonic() - t0) * 1000
        print("\n=== 7. LIVE READ-ONLY IPC ADAPTER (collab.py status) ===")
        print(f"  ok={live_ipc['ok']} backend={live_ipc['result'].get('backend')} in {live_ipc_ms:.2f} ms")

        # 8. Break-even chain length: 2-step vs 4-step execute()
        s2 = "m = mem.write_propose(title='s2', content='v')\nr = mem.recall_chain(query='s2')\nresult(len(r['hits']))"
        t0 = time.monotonic()
        r2 = broker.execute(s2, use_bwrap=True, use_cgroup=True)
        s2_ms = (time.monotonic() - t0) * 1000
        print("\n=== 8. CHAIN LENGTH BREAK-EVEN (bwrap + cgroup v2) ===")
        print(f"  2-step execute(): ok={r2['ok']} in {s2_ms:.2f} ms ({s2_ms/2:.2f} ms/op)")
        print(f"  4-step execute(): ok={exec_res['ok']} in {exec_ms:.2f} ms ({exec_ms/4:.2f} ms/op)")


if __name__ == "__main__":
    main()
