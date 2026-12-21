"""Tests for 4-class telemetry taxonomy, per-task summary, and compact fs discovery."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compare_telemetry
from code_mode_mcp import ParentMCPBroker

MANIFEST = HERE / "manifest.json"


class TestTelemetryAndCompactFS(unittest.TestCase):
    def test_outcome_taxonomy_and_task_summary(self) -> None:
        self.assertEqual(compare_telemetry.classify_outcome("native_cli", "cli:ls", 1, None), "ok")
        self.assertEqual(compare_telemetry.classify_outcome("native_cli", "cli:systemctl", 0, "exit_3"), "expected_diagnostic")
        self.assertEqual(compare_telemetry.classify_outcome("native_cli", "cli:grep", 0, "exit_1"), "expected_diagnostic")
        self.assertEqual(compare_telemetry.classify_outcome("native_cli", "cli:python3", 0, "exit_1"), "recoverable_op_error")
        self.assertEqual(compare_telemetry.classify_outcome("native_fs", "edit_file", 0, "tool_error"), "recoverable_op_error")
        self.assertEqual(compare_telemetry.classify_outcome("native_cli", "cli:timeout", 0, "exit_124"), "genuine_failure")

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            tp.write_text(
                "\n".join([
                    json.dumps({"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "task 1"}),
                    json.dumps({"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "ok"}),
                    json.dumps({"step_index": 5, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "task 2"}),
                    json.dumps({"step_index": 6, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Command exited with code 1"}),
                ]),
                encoding="utf-8",
            )
            rows = [
                {"source": "native_fs", "op": "read_file", "ok": 1, "error_class": None, "bytes_in": 40, "bytes_out": 400, "transcript_path": str(tp), "step_idx": 2},
                {"source": "native_cli", "op": "cli:systemctl", "ok": 0, "error_class": "exit_3", "bytes_in": 40, "bytes_out": 200, "transcript_path": str(tp), "step_idx": 3},
                {"source": "native_cli", "op": "cli:python3", "ok": 0, "error_class": "exit_1", "bytes_in": 40, "bytes_out": 360, "transcript_path": str(tp), "step_idx": 6},
                {"source": "native_cli", "op": "cli:python3", "ok": 1, "error_class": None, "bytes_in": 40, "bytes_out": 160, "transcript_path": str(tp), "step_idx": 7},
            ]
            ts = compare_telemetry.summarize_tasks(rows)
            self.assertEqual(ts["n_tasks"], 2)
            # Task 1 has an expected_diagnostic (not a true error), so clean_tasks=1
            self.assertEqual(ts["clean_tasks"], 1)
            self.assertEqual(ts["errored_tasks"], 1)
            self.assertEqual(ts["clean_avg_tok"], 170.0)
            self.assertEqual(ts["errored_avg_tok"], 150.0)

    def test_compact_fs_ops_and_boundary_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            root.mkdir()
            (root / "alpha.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
            (root / "beta.py").write_text("x = 'hello' + ' ' * 200 + 'end'\n", encoding="utf-8")
            outside = Path(td) / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            (root / "link_out.txt").symlink_to(outside)

            broker = ParentMCPBroker("antigravity", "compact_test", MANIFEST, root, Path(td) / "db.sqlite")

            # Discoverable via search('fs')
            sres = broker.search("fs")
            op_names = [r["op"] for r in sres["results"]]
            self.assertIn("fs.list_compact", op_names)
            self.assertIn("fs.grep_compact", op_names)

            # Single execute() combining list_compact + grep_compact
            ex = broker.execute(
                """
ls_res = fs.list_compact(path=".", glob="*.py", max_entries=10)
gr_res = fs.grep_compact(pattern="hello", path=".", glob="*.py", max_line_chars=40)
result({"listed": [e["name"] for e in ls_res["entries"]], "matches": gr_res["matches"]})
""",
                use_bwrap=False,
                use_cgroup=False,
            )
            self.assertTrue(ex["ok"], ex)
            self.assertEqual(set(ex["result"]["listed"]), {"alpha.py", "beta.py"})
            self.assertEqual(len(ex["result"]["matches"]), 2)
            self.assertTrue(all(len(m["text"]) <= 40 for m in ex["result"]["matches"]))

            # Single-call fs.list_compact takes fast path while retaining boundary checks
            fast_ex = broker.execute("result(fs.list_compact(path='.', glob='*.py'))")
            self.assertTrue(fast_ex["ok"], fast_ex)
            self.assertEqual(fast_ex["routed_via"], "in_process_fast_path")

            # Traversal / symlink blocked (both via call_verb and fast-path execute)
            bad = broker.call_verb("fs.list_compact", {"path": "../secret.txt"}, source="stub")
            self.assertFalse(bad["ok"])
            bad_ex = broker.execute("result(fs.list_compact(path='../secret.txt'))")
            self.assertFalse(bad_ex["ok"])

    def test_distill_training_log_preserves_latest_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            root.mkdir()
            broker = ParentMCPBroker("antigravity", "distill_test", MANIFEST, root, Path(td) / "db.sqlite")

            log_lines = [
                "header line 1: init run",
                "header line 2: config",
                "header line 3: dataset ready",
                "header line 4: model ready",
                "header line 5: optimizer ready",
            ]
            for ep in range(1, 31):
                log_lines.append(f"Epoch {ep:02d}/30 | loss={1.5 - ep * 0.03:.4f} | dom_acc={0.5 + ep * 0.01:.4f}")
                log_lines.append(f"noise step detail ep={ep} grad_norm=0.42 lr=1e-4")
            log_lines.insert(22, "ERROR: transient nan gradient recovered at step 110")
            log_lines.extend([
                "SUMMARY: final_acc=0.91",
                "peak_gpu_mem=412.5 MiB",
                "wall_s=120.4",
                "tail anchor 4",
                "tail anchor 5 done",
            ])
            res = broker.call_verb(
                "distill",
                {"text": "\n".join(log_lines), "content_class": "training_log", "max_bytes": 1100},
                source="stub",
            )
            self.assertTrue(res["ok"], res)
            data = res["result"]
            self.assertEqual(data["content_class"], "training_log")
            texts = [item["text"] for item in data["extracted"]]
            line_nums = [item["line"] for item in data["extracted"]]
            # Chronologically ordered
            self.assertEqual(line_nums, sorted(line_nums))
            # Errors and latest epochs are preserved while noise is dropped
            self.assertTrue(any("ERROR: transient nan gradient" in t for t in texts))
            self.assertTrue(any("Epoch 30/30" in t for t in texts))
            self.assertFalse(any("noise step detail" in t for t in texts))

    def test_pretool_cli_redirect_scope(self) -> None:
        import shadow_vanilla_telemetry as svt

        ws = str(Path(__file__).resolve().parent)
        # Deny bare workspace ls/grep/rg/find
        for cmd in (
            "ls -la tools/asthenos_beyond",
            f"ls {ws}/geode_runner",
            "grep -rn distill_fn tools/asthenos_beyond",
            "rg -n -e ShadowGeode tools/",
            "find geode_runner -name '*.py'",
        ):
            reason = svt._check_cli_redirect("run_command", {"CommandLine": cmd}, cwd=ws)
            self.assertIsNotNone(reason, f"Expected deny for: {cmd}")
            self.assertLessEqual(len(reason.split()), 20)

        # Allow piped/compound commands and paths outside workspace root
        for cmd in (
            "ls -la tools | head -n 5",
            "grep -rn foo tools && pytest",
            "ls -la /var/tmp/asthenos_beyond/geode_judge_v1",
            "rg -n ERROR /tmp/asthenos_beyond/run.log",
            "find /tmp/asthenos_beyond/brain -maxdepth 1",
            "ls -la",  # when cwd is outside workspace
        ):
            target_cwd = "/tmp" if cmd == "ls -la" else ws
            self.assertIsNone(
                svt._check_cli_redirect("run_command", {"CommandLine": cmd}, cwd=target_cwd),
                f"Expected allow for: {cmd}",
            )

    def test_compact_fs_outline_slice_read_many_and_read_guard(self) -> None:
        import os
        import shadow_vanilla_telemetry as svt

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            sub = root / "pkg" / "deep"
            sub.mkdir(parents=True)
            py_lines = ["class Alpha:", "    def method_one(self, x):", "        return x + 1", "", "def top_fn(a, b):", "    return a * b"]
            big_py = root / "big_mod.py"
            big_py.write_text("\n".join(py_lines + [f"v_{i:04d} = 'payload_{i:04d}_padding'" for i in range(600)]), encoding="utf-8")
            (sub / "leaf.py").write_text("z = 1\n", encoding="utf-8")

            broker = ParentMCPBroker("antigravity", "slice_test", MANIFEST, root, Path(td) / "db.sqlite")

            # fs.list_compact honors max_depth without raising unexpected kwarg
            d1 = broker.execute("result(fs.list_compact(path='.', max_depth=1))")
            self.assertTrue(d1["ok"], d1)
            names1 = {e["name"] for e in d1["result"]["entries"]}
            self.assertIn("pkg", names1)
            self.assertNotIn("pkg/deep/leaf.py", names1)

            d3 = broker.execute("result(fs.list_compact(path='.', max_depth=3))")
            self.assertTrue(d3["ok"], d3)
            self.assertIn("pkg/deep/leaf.py", {e["name"] for e in d3["result"]["entries"]})

            # fs.outline extracts class + functions cleanly
            out_ex = broker.execute("result(fs.outline(path='big_mod.py'))")
            self.assertTrue(out_ex["ok"], out_ex)
            sigs = [it["sig"] for it in out_ex["result"]["items"]]
            self.assertTrue(any("class Alpha" in s for s in sigs))
            self.assertTrue(any("def top_fn(a, b)" in s for s in sigs))

            # fs.read_slice returns bounded range & fs.read_many batches with containment
            sl_ex = broker.execute("result(fs.read_slice(path='big_mod.py', start_line=5, end_line=6))")
            self.assertTrue(sl_ex["ok"], sl_ex)
            self.assertIn("def top_fn(a, b):", sl_ex["result"]["content"])

            rm_ex = broker.execute("result(fs.read_many(specs=[{'path': 'big_mod.py', 'start_line': 1, 'end_line': 3}, 'pkg/deep/leaf.py']))")
            self.assertTrue(rm_ex["ok"], rm_ex)
            self.assertEqual(rm_ex["result"]["count"], 2)

            bad_rm = broker.execute("result(fs.read_many(specs=['../outside.txt']))")
            self.assertFalse(bad_rm["ok"])

            # PreToolUse read_file slice guard scopes strictly to large/wide workspace text reads
            prev_ws = os.environ.get("ASTHENOS_WORKSPACE")
            os.environ["ASTHENOS_WORKSPACE"] = str(root)
            try:
                self.assertIsNotNone(svt._check_read_slice_guard("read_file", {"Path": str(big_py)}))
                self.assertIsNotNone(svt._check_read_slice_guard("read_file", {"Path": str(big_py), "StartLine": 1, "EndLine": 400}))
                self.assertIsNone(svt._check_read_slice_guard("read_file", {"Path": str(big_py), "StartLine": 1, "EndLine": 120}))
                self.assertIsNone(svt._check_read_slice_guard("read_file", {"Path": str(sub / "leaf.py")}))  # small file allowed
                self.assertIsNone(svt._check_read_slice_guard("read_file", {"Path": "/tmp/some_big_log.log"}))  # outside ws allowed
            finally:
                if prev_ws is None:
                    os.environ.pop("ASTHENOS_WORKSPACE", None)
                else:
                    os.environ["ASTHENOS_WORKSPACE"] = prev_ws


if __name__ == "__main__":
    unittest.main()
