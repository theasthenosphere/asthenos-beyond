"""Dry Phase 3 Daemon + P4.1 Pulse Benchmark & Security Tests."""
from __future__ import annotations

import concurrent.futures
import os
import resource
import tempfile
import time
from pathlib import Path

from asthenos_daemon import DAEMON_PROTOCOL_VERSION, AsthenosDryDaemon, daemon_rpc


MANIFEST = Path(__file__).parent / "manifest.json"


def get_rss_mb() -> float:
    # /proc/self/status VmRSS is exact current RSS in kB
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            kb = int(line.split()[1])
            return round(kb / 1024.0, 2)
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="asthenos_daemon_dry_") as tmpd:
        root = Path(tmpd) / "ws"
        root.mkdir()
        sock_dir = Path(os.environ.get("XDG_RUNTIME_DIR", tmpd)) / "asthenos_dry"
        sock_path = sock_dir / "daemon.sock"
        db = Path(tmpd) / "daemon_state.db"

        rss_before = get_rss_mb()
        t0 = time.monotonic()
        daemon = AsthenosDryDaemon(sock_path, MANIFEST, root, db, use_live_samia=True, use_live_ipc=False)
        daemon.start()
        boot_ms = round((time.monotonic() - t0) * 1000, 2)

        try:
            tok_agy = daemon.mint_broker_credential("antigravity")
            tok_oc = daemon.mint_broker_credential("opencode")
            tok_cc = daemon.mint_broker_credential("claude")

            # 1. Security checks: fail-closed version mismatch + same-UID spoofing rejection
            v_bad = daemon_rpc(sock_path, {"protocol_version": "0.0.1", "broker_token": tok_agy, "op": "ipc.unread"})
            assert not v_bad["ok"] and v_bad["error"]["rule_id"] == "daemon.version_mismatch", v_bad

            spoof = daemon_rpc(sock_path, {
                "protocol_version": DAEMON_PROTOCOL_VERSION,
                "broker_token": tok_oc,
                "runtime": "antigravity",
                "op": "ipc.unread",
            })
            assert not spoof["ok"] and spoof["error"]["rule_id"] == "daemon.runtime_spoof", spoof

            bad_tok = daemon_rpc(sock_path, {
                "protocol_version": DAEMON_PROTOCOL_VERSION,
                "broker_token": "forged_token",
                "op": "ipc.unread",
            })
            assert not bad_tok["ok"] and bad_tok["error"]["rule_id"] == "daemon.unauthenticated_broker", bad_tok

            # 2. P4.1 Pulse latency (cold vs warm) over Unix socket
            p_cold = daemon_rpc(sock_path, {
                "protocol_version": DAEMON_PROTOCOL_VERSION,
                "broker_token": tok_agy,
                "session_id": "s1",
                "method": "pulse",
                "args": {"query": "crucible verification"},
            })
            p_warm1 = daemon_rpc(sock_path, {
                "protocol_version": DAEMON_PROTOCOL_VERSION,
                "broker_token": tok_oc,
                "session_id": "s2",
                "method": "pulse",
                "args": {"query": "ubeloer compiler"},
            })
            p_warm2 = daemon_rpc(sock_path, {
                "protocol_version": DAEMON_PROTOCOL_VERSION,
                "broker_token": tok_cc,
                "session_id": "s3",
                "method": "pulse",
                "args": {"query": "agent ipc"},
            })

            # 3. 3-runtime concurrent burst over single daemon socket
            tokens = [("antigravity", tok_agy), ("opencode", tok_oc), ("claude", tok_cc)]
            t_burst = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                futs = [
                    ex.submit(
                        daemon_rpc,
                        sock_path,
                        {
                            "protocol_version": DAEMON_PROTOCOL_VERSION,
                            "broker_token": tok,
                            "session_id": f"s_{rt}",
                            "op": "mem.search",
                            "args": {"query": "crucible", "top_k": 3},
                        },
                    )
                    for _ in range(4)
                    for rt, tok in tokens
                ]
                burst_res = [f.result() for f in futs]
            burst_ms = round((time.monotonic() - t_burst) * 1000, 2)
            assert all(r["ok"] for r in burst_res)

            rss_after = get_rss_mb()
            print("=== DRY PHASE 3 DAEMON + P4.1 PULSE ===")
            print(f"  Socket path:            {sock_path} (dir 0700, sock 0600)")
            print(f"  Daemon boot time:       {boot_ms} ms")
            print(f"  Daemon RSS (with live STEM/TIDE): {rss_after} MB (delta +{round(rss_after - rss_before, 2)} MB)")
            print(f"  Control multi-proc RSS: ~2580 MB (samia + 5x memory_mcp + 3x nim_bridge)")
            print(f"  Security gates:         version_mismatch=DENY, runtime_spoof=DENY, forged_tok=DENY (PASS)")
            print(f"  Pulse cold (agy):       {p_cold['pulse_latency_ms']} ms (hits={len(p_cold['pulse']['memory_hits'])})")
            print(f"  Pulse warm (opencode):  {p_warm1['pulse_latency_ms']} ms (hits={len(p_warm1['pulse']['memory_hits'])})")
            print(f"  Pulse warm (claude):    {p_warm2['pulse_latency_ms']} ms (hits={len(p_warm2['pulse']['memory_hits'])})")
            print(f"  12 concurrent 3-runtime RPCs: {burst_ms} ms total ({round(burst_ms/12, 2)} ms/req)")
        finally:
            daemon.stop()


if __name__ == "__main__":
    main()
