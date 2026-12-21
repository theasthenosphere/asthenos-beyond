"""Tests for pure-C GEODE shadow index & ASTHENOS_GEODE_MODE toggle in asthenos_beyond."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import geode_shadow
from code_mode_mcp import ParentMCPBroker


MANIFEST = HERE / "manifest.json"
MEM_DIR = Path(os.environ.get("ASTHENOS_MEMORY_DIR", str(Path.home() / ".local/share/asthenos")))


class TestGeodeShadow(unittest.TestCase):
    def test_quantize_roundtrip_and_c_embed(self) -> None:
        if not geode_shadow.is_available():
            self.skipTest("GEODE bundle not available")
        vecs = geode_shadow.embed_texts(["UBELoER crucible verification gate", "INT2 quantization"], is_query=True)
        self.assertEqual(vecs.shape, (2, 384))
        norms = np.linalg.norm(vecs, axis=1)
        np.testing.assert_allclose(norms, np.ones(2), atol=1e-4)

        q8 = geode_shadow.quantize_i8(vecs)
        self.assertEqual(q8.dtype, np.int8)
        rec = geode_shadow.dequantize_i8_renorm(q8)
        cos = np.sum(vecs * rec, axis=1)
        self.assertTrue(np.all(cos > 0.998), f"cosine loss too high: {cos}")

    def test_incremental_build_and_tombstone_filter(self) -> None:
        if not geode_shadow.is_available():
            self.skipTest("GEODE bundle not available")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mem = root / "mem"
            nodes = mem / "nodes"
            vidx = mem / "vector_index"
            sidx = root / "shadow_geode"
            nodes.mkdir(parents=True)
            vidx.mkdir(parents=True)

            (nodes / "a_crucible.md").write_text("---\nname: crucible_gate\n---\nUBELoER self-compiler gate passes cleanly.\n")
            (nodes / "b_tombstoned.md").write_text("---\nname: crucible_old\n---\nOld obsolete crucible note.\n")
            (vidx / "manifest.json").write_text(json.dumps({
                "entries": {"b_tombstoned.md": {"tombstoned": True, "row": 0}}
            }))

            m1 = geode_shadow.build_shadow_index(mem, index_dir=sidx)
            self.assertEqual(m1["node_count"], 2)
            self.assertEqual(m1["embedded_count"], 2)
            self.assertEqual(m1["storage_dtype"], "int8")

            # Second incremental run with no file edits should reuse 100% cache
            m2 = geode_shadow.build_shadow_index(mem, index_dir=sidx)
            self.assertEqual(m2["embedded_count"], 0)
            self.assertEqual(m2["cached_count"], 2)

            hits = geode_shadow.query_shadow_index(mem, "crucible gate", top_k=5, index_dir=sidx)
            hit_ids = [h["node"] for h in hits]
            self.assertIn("a_crucible.md", hit_ids)
            self.assertNotIn("b_tombstoned.md", hit_ids)

    def test_primary_mode_zero_torch_and_shadow_mode(self) -> None:
        if not (geode_shadow.is_available() and geode_shadow.shadow_index_ready()):
            self.skipTest("Live shadow GEODE index not yet built")

        # 1. Subprocess test in ASTHENOS_GEODE_MODE=primary verifying torch is NOT imported
        script = f"""
import json, sys
sys.path.insert(0, {str(HERE)!r})
from pathlib import Path
from code_mode_mcp import ParentMCPBroker
broker = ParentMCPBroker("antigravity", "geode_p", Path({str(MANIFEST)!r}), Path(str(HERE)), Path("/tmp/test_geode_primary.db"), use_live_samia=True)
res = broker.call_verb("mem.search", {{"query": "crucible gate", "top_k": 3}}, source="verb")
print(json.dumps({{
    "torch_loaded": "torch" in sys.modules,
    "backend": res["result"]["backend"],
    "mode": res["result"]["mode"],
    "n_hits": len(res["result"]["results"]),
}}))
"""
        env = dict(os.environ)
        env["ASTHENOS_GEODE_MODE"] = "primary"
        proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertFalse(out["torch_loaded"])
        self.assertEqual(out["backend"], "samia_live+geode_c")
        self.assertEqual(out["mode"], "geode_parallel")
        self.assertGreater(out["n_hits"], 0)

        # 2. Shadow mode check (in-process broker with mode='shadow_geode')
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "t.db"
            broker = ParentMCPBroker(
                "antigravity",
                "geode_sh",
                MANIFEST,
                Path(str(HERE)),
                db_p,
                use_live_samia=True,
            )
            res = broker.call_verb("mem.search", {"query": "crucible gate", "top_k": 3, "mode": "shadow_geode"}, source="verb")
            self.assertTrue(res["ok"])
            r = res["result"]
            self.assertEqual(r["backend"], "samia_live")
            self.assertEqual(r["mode"], "hybrid_shadow_geode")
            self.assertIn("shadow_geode", r)
            self.assertEqual(len(r["shadow_geode"]["geode_top_ids"]), 3)
            import sqlite3
            with sqlite3.connect(db_p) as conn:
                rows = conn.execute("SELECT query_preview, geode_top1, minilm_top1, overlap_at_k FROM shadow_geode_log").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "crucible gate")


if __name__ == "__main__":
    unittest.main()
