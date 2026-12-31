"""3-Way Retrieval Benchmark: Vanilla (vector+coact) vs. Fast (Stage 1) vs. Parallel Hybrid (RRF)."""
from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

from asthenos_sdk import DEFAULT_MEMORY_DIR, _try_load_samia
from code_mode_mcp import ParentMCPBroker


MANIFEST = Path(__file__).parent / "manifest.json"
QUERIES = [
    "crucible verification",
    "ubeloer abi",  # historical query retained for comparable benchmark results
    "opencode v2 harness",
    "hid bridge checksum",
    "int2 trbe quantization",
]


def main() -> None:
    samia = _try_load_samia()
    assert samia is not None, "STAM/TIDE live backend unavailable (samia_live)"

    with tempfile.TemporaryDirectory(prefix="ret3_") as tmpd:
        root = Path(tmpd) / "ws"
        root.mkdir()
        broker = ParentMCPBroker("antigravity", "ret3", MANIFEST, root, Path(tmpd) / "s.db", use_live_samia=True)

        # Warm up once
        broker.call_verb("mem.search", {"query": "warmup", "top_k": 3, "mode": "fast"})

        stats = {
            "vanilla": {"ms": [], "n": 0, "coact": 0},
            "fast": {"ms": [], "n": 0, "coact": 0},
            "hybrid": {"ms": [], "n": 0, "both": 0},
        }

        for q in QUERIES:
            t0 = time.monotonic()
            v_raw = samia.memory_search(DEFAULT_MEMORY_DIR, q, top_k=3, record_coactivation=False, include_vector=True)
            stats["vanilla"]["ms"].append((time.monotonic() - t0) * 1000)
            v_hits = v_raw.get("hits", v_raw) if isinstance(v_raw, dict) else (v_raw or [])
            stats["vanilla"]["n"] += len(v_hits)
            stats["vanilla"]["coact"] += sum(1 for h in v_hits if h.get("via") == "coactivation")

            t0 = time.monotonic()
            f_res = broker.call_verb("mem.search", {"query": q, "top_k": 3, "mode": "fast"})["result"]["results"]
            stats["fast"]["ms"].append((time.monotonic() - t0) * 1000)
            stats["fast"]["n"] += len(f_res)

            t0 = time.monotonic()
            h_res = broker.call_verb("mem.search", {"query": q, "top_k": 3, "mode": "hybrid"})["result"]["results"]
            stats["hybrid"]["ms"].append((time.monotonic() - t0) * 1000)
            stats["hybrid"]["n"] += len(h_res)
            stats["hybrid"]["both"] += sum(1 for h in h_res if h.get("via") == "lexical_entity+vector")

            print(f"\nQuery: {q!r}")
            print(f"  Vanilla ({stats['vanilla']['ms'][-1]:6.1f} ms): {[h.get('node') for h in v_hits[:3]]}")
            print(f"  Fast S1 ({stats['fast']['ms'][-1]:6.1f} ms): {[h.get('node') for h in f_res[:3]]}")
            print(f"  Hybrid  ({stats['hybrid']['ms'][-1]:6.1f} ms): {[(h.get('node'), h.get('via')) for h in h_res[:3]]}")

        print("\n=== SUMMARY (5 QUERIES, top_k=3) ===")
        for k, s in stats.items():
            avg_ms = sum(s["ms"]) / len(s["ms"])
            print(f"  {k:8s} | avg_ms={avg_ms:7.1f} | total_hits={s['n']:2d} | extra={ {kk:vv for kk,vv in s.items() if kk not in ('ms','n')} }")


if __name__ == "__main__":
    main()
