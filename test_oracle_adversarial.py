"""Independent Adversarial & Fault-Injection Oracle Suite (Dry V2.5.2)."""
from __future__ import annotations

import concurrent.futures
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from asthenos_guard import ApprovalGrant, canonical_json_hash
from code_mode_mcp import ParentMCPBroker


MANIFEST = Path(__file__).parent / "manifest.json"


def _bwrap_works() -> bool:
    try:
        return subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--", "true"],
            capture_output=True, timeout=5,
        ).returncode == 0
    except Exception:
        return False


BWRAP_OK = _bwrap_works()


class AdversarialOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="codemode_oracle_")
        self.root = Path(self._tmp.name) / "ws"
        self.outside = Path(self._tmp.name) / "outside"
        self.root.mkdir()
        self.outside.mkdir()
        (self.root / "hello.txt").write_text("hello v1\n", encoding="utf-8")
        (self.outside / "secret.txt").write_text("TOP_SECRET\n", encoding="utf-8")
        self.db = Path(self._tmp.name) / "state.db"
        self.broker = ParentMCPBroker("antigravity", "sess_a", MANIFEST, self.root, self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_symlink_and_dotdot_escape_blocked(self) -> None:
        (self.root / "evil_link").symlink_to(self.outside / "secret.txt")
        r1 = self.broker.call_verb("fs.read", {"path": "evil_link"})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["error"]["rule_id"], "fs.symlink")

        r2 = self.broker.call_verb("fs.read", {"path": "../outside/secret.txt"})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"]["rule_id"], "fs.dotdot")

    def test_02_hardlink_blocked_on_apply(self) -> None:
        os.link(self.outside / "secret.txt", self.root / "hard.txt")
        h = hashlib.sha256(b"TOP_SECRET\n").hexdigest()
        r = self.broker.call_verb("fs.apply", {"path": "hard.txt", "new_content": "pwn", "expected_sha256": h})
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"]["rule_id"], "fs.hardlink")

    def test_03_toctou_hash_precondition_blocks_stale_apply(self) -> None:
        r = self.broker.call_verb("fs.apply", {"path": "hello.txt", "new_content": "hello v2\n", "expected_sha256": "0" * 64})
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"]["rule_id"], "fs.hash_precondition")

    @unittest.skipUnless(BWRAP_OK, "bwrap user namespace unavailable")
    def test_04_sandbox_cannot_import_guard_or_read_outside(self) -> None:
        ok_res = self.broker.execute(
            "m = mem.write_propose(title='ok', content='hi')\nresult(m['status'])",
            use_bwrap=True,
            use_cgroup=True,
        )
        self.assertTrue(ok_res["ok"], f"Positive sandbox check failed: {ok_res}")
        self.assertEqual(ok_res["result"], "proposed")

        res = self.broker.execute(
            "import asthenos_guard\nresult('escaped')",
            use_bwrap=True,
            use_cgroup=True,
        )
        self.assertFalse(res["ok"])

        res2 = self.broker.execute(
            f"open({str(self.outside / 'secret.txt')!r}).read()",
            use_bwrap=True,
            use_cgroup=True,
        )
        self.assertFalse(res2["ok"])

    def test_05_out_id_and_scratch_ownership_isolation(self) -> None:
        d = self.broker.call_verb("distill", {"text": "A\n" * 3000, "pattern": "A", "max_bytes": 256})
        self.assertTrue(d["ok"])
        out_id = d["result"]["out_id"]
        self.assertIsNotNone(out_id)

        other_broker = ParentMCPBroker("opencode", "sess_b", MANIFEST, self.root, self.db)
        r_other = other_broker.call_verb("mem.read_slice", {"out_id": out_id})
        self.assertFalse(r_other["ok"])
        self.assertEqual(r_other["error"]["rule_id"], "ownership.out_id")

        self.broker.call_verb("mem.scratch_set", {"key": "k1", "value": "secret_val"})
        r_scr = other_broker.call_verb("mem.scratch_get", {"key": "k1"})
        self.assertTrue(r_scr["ok"])
        self.assertIsNone(r_scr["result"])

    def test_06_ipc_fencing_rejects_stale_owner(self) -> None:
        l1 = self.broker.call_verb("ipc.lock", {"resource": "repo_lock", "ttl_s": 0})
        self.assertTrue(l1["ok"])
        gen1 = l1["result"]["fencing_token"]

        other = ParentMCPBroker("opencode", "sess_b", MANIFEST, self.root, self.db)
        l2 = other.call_verb("ipc.lock", {"resource": "repo_lock", "ttl_s": 60})
        self.assertTrue(l2["ok"])
        gen2 = l2["result"]["fencing_token"]
        self.assertGreater(gen2, gen1)

        stale_post = self.broker.call_verb("ipc.post", {"channel": "c", "body": "stale", "resource": "repo_lock", "fencing_token": gen1})
        self.assertFalse(stale_post["ok"])
        self.assertEqual(stale_post["error"]["rule_id"], "ipc.stale_fence")

    def test_07_idempotency_rejects_altered_args_and_reports_status(self) -> None:
        r1 = self.broker.call_verb("mem.write_propose", {"title": "t1", "content": "c1", "idempotency_key": "k_fixed"})
        self.assertTrue(r1["ok"])
        r2 = self.broker.call_verb("mem.write_propose", {"title": "t1", "content": "ALTERED", "idempotency_key": "k_fixed"})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"]["rule_id"], "idempotency.mismatch")

        st = self.broker.call_verb("mem.get_mutation_status", {"idempotency_key": "k_fixed"})
        self.assertTrue(st["ok"])
        self.assertEqual(st["result"]["state"], "COMMITTED")

    def test_08_suit_narrowing_and_one_use_approval(self) -> None:
        suit = ParentMCPBroker("research_suit", "sess_r", MANIFEST, self.root, self.db)
        denied = suit.call_verb("mem.write_propose", {"title": "x", "content": "y"})
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"]["rule_id"], "auth.impact")

        # Authoritative commit requires one-use approval bound to exec_id + args
        p = self.broker.call_verb("mem.write_propose", {"title": "n", "content": "v"})
        nid = p["result"]["id"]
        auth = self.broker._new_authority(exec_id="exec_app")
        auth.impact_classes.append("irreversible")
        app = ApprovalGrant(
            approval_id="app_1",
            operation="mem.write_authoritative",
            canonical_args_hash=canonical_json_hash({"node_id": nid}),
            execution_id="exec_app",
            resolved_target="",
            content_hash="",
            proposed_effect="commit",
            policy_version=self.broker.registry.policy_version,
            expires_at=9999999999.0,
        )
        ok1 = self.broker.call_verb("mem.write_authoritative", {"node_id": nid}, approval=app, authority=auth)
        self.assertTrue(ok1["ok"])
        reuse = self.broker.call_verb("mem.write_authoritative", {"node_id": nid}, approval=app, authority=auth)
        self.assertFalse(reuse["ok"])
        self.assertEqual(reuse["error"]["rule_id"], "approval.reused")

    def test_09_verbatim_passthrough_and_e2e_concurrency(self) -> None:
        v = self.broker.call_verb("distill", {"text": "PASS 12/12\n", "content_class": "exact_test_output"})
        self.assertTrue(v["ok"])
        self.assertTrue(v["result"]["verbatim"])

        # Concurrent read + write through ParentMCPBroker
        def _worker(i: int):
            return self.broker.call_verb("mem.write_propose", {"title": f"t{i}", "content": f"c{i}"})

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(_worker, i) for i in range(12)]
            results = [f.result() for f in futs]
        self.assertTrue(all(r["ok"] for r in results))

    @unittest.skipUnless(BWRAP_OK, "bwrap user namespace unavailable")
    def test_10_deterministic_fast_path_and_exploratory_steer(self) -> None:
        # 1. Single-call script deterministically fast-paths in-process (~2ms, no bwrap spawn)
        fp = self.broker.execute("ipc.unread(channel='default')")
        self.assertTrue(fp["ok"])
        self.assertEqual(fp["routed_via"], "in_process_fast_path")

        # 2. Exploratory script pauses for steer, preserves state, and resumes cleanly
        p1 = self.broker.execute(
            "m = mem.write_propose(title='exp1', content='clue_alpha')\n"
            "pause_for_steer(evidence=m, hint='inspect clue', state={'node_id': m['id']})",
            use_bwrap=True,
            use_cgroup=True,
        )
        self.assertTrue(p1["ok"])
        self.assertEqual(p1["status"], "paused_for_steer")
        esid = p1["explore_session_id"]

        p2 = self.broker.execute(
            "r = mem.recall_chain(query='clue_alpha')\n"
            "result({'prior_id': explore_state['node_id'], 'hits': len(r['hits'])})",
            use_bwrap=True,
            use_cgroup=True,
            explore_session_id=esid,
        )
        self.assertTrue(p2["ok"])
        self.assertEqual(p2["status"], "completed")
        self.assertEqual(p2["result"]["hits"], 1)

    def test_11_concurrent_toctou_race(self) -> None:
        import threading
        r0 = self.broker.call_verb("fs.read", {"path": "hello.txt"})
        self.assertTrue(r0["ok"])
        stale_hash = r0["result"]["sha256"]

        barrier = threading.Barrier(2)
        results: Dict[str, Any] = {}

        def _racer() -> None:
            barrier.wait()
            (self.root / "hello.txt").write_text("concurrently_modified\n", encoding="utf-8")

        def _applier() -> None:
            barrier.wait()
            # Slight yield so concurrent write lands mid-flight
            results["apply"] = self.broker.call_verb(
                "fs.apply",
                {"path": "hello.txt", "new_content": "my_edit\n", "expected_sha256": stale_hash},
            )

        t1 = threading.Thread(target=_racer)
        t2 = threading.Thread(target=_applier)
        t1.start(); t2.start(); t1.join(); t2.join()
        if not results["apply"]["ok"]:
            self.assertEqual(results["apply"]["error"]["rule_id"], "fs.hash_precondition")
        else:
            # If apply won the race first, a second apply with stale_hash must still fail
            r2 = self.broker.call_verb(
                "fs.apply",
                {"path": "hello.txt", "new_content": "my_edit_2\n", "expected_sha256": stale_hash},
            )
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["error"]["rule_id"], "fs.hash_precondition")

    @unittest.skipUnless(BWRAP_OK, "bwrap user namespace unavailable")
    def test_12_sandbox_env_zero_tokens_and_unknown_reconciliation(self) -> None:
        os.environ["ASTHENOS_TEST_SECRET_TOKEN"] = "super_secret_should_not_leak"
        try:
            # Restricted __builtins__ blocks `import os` outright inside execute()
            res = self.broker.execute(
                "import os\nresult(dict(os.environ))",
                use_bwrap=True,
                use_cgroup=True,
            )
            self.assertFalse(res["ok"])
            self.assertIn("__import__", res.get("error", ""))

            # Also verify parent /proc/<pid>/environ cannot be opened from inside bwrap
            pid = os.getpid()
            res_proc = self.broker.execute(
                f"open('/proc/{pid}/environ').read()",
                use_bwrap=True,
                use_cgroup=True,
            )
            self.assertFalse(res_proc["ok"])
        finally:
            os.environ.pop("ASTHENOS_TEST_SECRET_TOKEN", None)

        # Simulate mid-mutation crash leaving state UNKNOWN, then reconcile via get_mutation_status
        self.broker.store.begin_mutation("crash_k1", "fs.apply", "reqhash_1")
        self.broker.store.finish_mutation("crash_k1", "UNKNOWN", None)
        st = self.broker.call_verb("mem.get_mutation_status", {"idempotency_key": "crash_k1"})
        self.assertTrue(st["ok"])
        self.assertEqual(st["result"]["state"], "UNKNOWN")

    def test_13_adversarial_distill_needle_recall(self) -> None:
        # Hard mode: 20 needles (19 early WARN/ERROR + 1 late FATAL) across 8,000 lines within 1,024 B budget
        lines = [f"INFO {i:05d}: heartbeat ok" for i in range(8000)]
        for k in range(19):
            lines[100 + k * 10] = f"WARN {100 + k * 10:05d}: minor retryable hiccup {k}"
        lines[7950] = "FATAL 07950: signature mismatch on block 0xdeadbeef"
        big_log = "\n".join(lines)
        d = self.broker.call_verb("distill", {"text": big_log, "pattern": "FATAL|ERROR|WARN|mismatch", "max_bytes": 1024})
        self.assertTrue(d["ok"])
        extracted_text = "\n".join(x["text"] for x in d["result"]["extracted"])
        self.assertIn("FATAL 07950: signature mismatch", extracted_text)
        self.assertTrue(d["result"]["truncated"])
        self.assertIsNotNone(d["result"]["out_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
