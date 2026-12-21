#!/usr/bin/env python3
"""Apples-to-Apples Scorecard, 4-Class Error Taxonomy & Per-Task Analyzer for Asthenos & Beyond."""
from __future__ import annotations

import argparse
import bisect
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DB_PATH = Path("/tmp/asthenos_beyond/telemetry.db")

_EXPECTED_DIAGNOSTIC_OPS = {
    ("cli:systemctl", "exit_3"),
    ("cli:grep", "exit_1"),
    ("cli:asthenos-failed-units-check", "exit_1"),
    ("cli:diff", "exit_1"),
    ("cli:pgrep", "exit_1"),
}

_RECOVERABLE_ERR_OPS = {
    "edit_file",
    "read_file",
    "mem.read",
    "cli:ls",
    "cli:grep",
    "cli:pytest",
    "cli:python3",
    "cli:cd",
}


def classify_outcome(source: str, op: str, ok: int, error_class: Optional[str]) -> str:
    """Classify a telemetry row into GPT's 4-category outcome taxonomy."""
    if ok:
        return "ok"
    ec = error_class or ""
    if (op, ec) in _EXPECTED_DIAGNOSTIC_OPS:
        return "expected_diagnostic"
    if ec in ("tool_error", "runtime_exception") or op in _RECOVERABLE_ERR_OPS:
        return "recoverable_op_error"
    return "genuine_failure"


def _load_turn_boundaries(transcript_path: Path) -> Tuple[List[int], Dict[int, Tuple[int, int, Optional[str]]]]:
    """Return sorted USER_EXPLICIT step_indices and step_idx -> (bytes_out, ok, error_class)."""
    turns: List[int] = []
    idx_map: Dict[int, Tuple[int, int, Optional[str]]] = {}
    if not transcript_path.exists():
        return turns, idx_map
    for ln in transcript_path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        si = obj.get("step_index")
        if si is None:
            continue
        si_int = int(si)
        if obj.get("type") == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            turns.append(si_int)
        content = obj.get("content", "") or ""
        b_out = len(content.encode("utf-8"))
        ok = 1
        err_cls = None
        if obj.get("status") == "ERROR" or obj.get("error"):
            ok = 0
            err_cls = "tool_error"
        else:
            m = re.search(r"Command exited with code (\d+)", content)
            if m and int(m.group(1)) != 0:
                ok = 0
                err_cls = f"exit_{m.group(1)}"
        idx_map[si_int] = (b_out, ok, err_cls)
    turns.sort()
    return turns, idx_map


def _backfill_from_transcripts(conn: sqlite3.Connection) -> int:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(telemetry)").fetchall()}
    if "transcript_path" not in cols or "step_idx" not in cols:
        return 0
    pending = conn.execute(
        "SELECT id, transcript_path, step_idx FROM telemetry WHERE bytes_out=0 AND transcript_path IS NOT NULL AND transcript_path != '' AND step_idx IS NOT NULL"
    ).fetchall()
    if not pending:
        return 0

    cache: Dict[str, Dict[int, Tuple[int, int, Optional[str]]]] = {}
    updated = 0
    for row_id, tp_str, s_idx in pending:
        if tp_str not in cache:
            _, cache[tp_str] = _load_turn_boundaries(Path(tp_str))
        hit = cache[tp_str].get(int(s_idx))
        if hit:
            b_out, ok, err_cls = hit
            conn.execute(
                "UPDATE telemetry SET bytes_out=?, ok=?, error_class=? WHERE id=?",
                (b_out, ok, err_cls, row_id),
            )
            updated += 1
    if updated:
        conn.commit()
    return updated


def summarize_tasks(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group telemetry rows by USER_EXPLICIT turn boundary when transcript metadata exists."""
    turn_cache: Dict[str, List[int]] = {}
    tasks: Dict[Tuple[str, int], Dict[str, Any]] = {}
    unmapped = 0
    for r in rows:
        tp = r.get("transcript_path") or ""
        si = r.get("step_idx")
        if not tp or si is None:
            unmapped += 1
            continue
        if tp not in turn_cache:
            turns, _ = _load_turn_boundaries(Path(tp))
            turn_cache[tp] = turns
        turns = turn_cache[tp]
        pos = bisect.bisect_right(turns, int(si)) - 1
        turn_id = turns[pos] if pos >= 0 else -1
        key = (tp, turn_id)
        t = tasks.setdefault(key, {"calls": 0, "tok": 0.0, "has_true_err": False, "true_errs": 0})
        t["calls"] += 1
        t["tok"] += float((r.get("bytes_in") or 0) + (r.get("bytes_out") or 0)) / 4.0
        outcome = classify_outcome(r["source"], r["op"], r["ok"], r.get("error_class"))
        if outcome in ("recoverable_op_error", "genuine_failure"):
            t["has_true_err"] = True
            t["true_errs"] += 1

    if not tasks:
        return {"n_tasks": 0, "unmapped_rows": unmapped}

    vals = list(tasks.values())
    clean = [v for v in vals if not v["has_true_err"]]
    errored = [v for v in vals if v["has_true_err"]]
    toks_sorted = sorted(v["tok"] for v in vals)
    calls_sorted = sorted(v["calls"] for v in vals)
    mid = len(toks_sorted) // 2

    def _avg(lst: List[Dict[str, Any]], k: str) -> float:
        return round(sum(x[k] for x in lst) / len(lst), 1) if lst else 0.0

    return {
        "n_tasks": len(vals),
        "unmapped_rows": unmapped,
        "avg_calls_per_task": _avg(vals, "calls"),
        "p50_calls_per_task": calls_sorted[mid],
        "max_calls_per_task": calls_sorted[-1],
        "avg_tok_per_task": _avg(vals, "tok"),
        "p50_tok_per_task": round(toks_sorted[mid], 1),
        "max_tok_per_task": round(toks_sorted[-1], 1),
        "clean_tasks": len(clean),
        "clean_avg_calls": _avg(clean, "calls"),
        "clean_avg_tok": _avg(clean, "tok"),
        "errored_tasks": len(errored),
        "errored_avg_calls": _avg(errored, "calls"),
        "errored_avg_tok": _avg(errored, "tok"),
    }


def main(argv: Optional[List[str]] = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tail", type=int, default=None, help="restrict analysis to the most recent N rows")
    args = ap.parse_args(argv)

    if not DB_PATH.exists():
        print(f"No telemetry DB at {DB_PATH}")
        return
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    backfilled = _backfill_from_transcripts(conn)

    if args.tail and args.tail > 0:
        all_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM (SELECT * FROM telemetry ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                (int(args.tail),),
            ).fetchall()
        ]
    else:
        all_rows = [dict(r) for r in conn.execute("SELECT * FROM telemetry").fetchall()]
    by_src: Dict[str, Dict[str, Any]] = {}
    outcomes = {"ok": 0, "expected_diagnostic": 0, "recoverable_op_error": 0, "genuine_failure": 0}
    by_op: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for r in all_rows:
        src = r["source"]
        op = r["op"]
        oc = classify_outcome(src, op, int(r["ok"]), r.get("error_class"))
        outcomes[oc] += 1
        is_true_err = int(oc in ("recoverable_op_error", "genuine_failure"))
        is_raw_err = int(int(r["ok"]) == 0)

        s = by_src.setdefault(src, {"n": 0, "raw_errs": 0, "true_errs": 0, "ms": 0.0, "bi": 0, "bo": 0})
        s["n"] += 1
        s["raw_errs"] += is_raw_err
        s["true_errs"] += is_true_err
        s["ms"] += float(r["duration_ms"])
        s["bi"] += int(r["bytes_in"] or 0)
        s["bo"] += int(r["bytes_out"] or 0)

        o = by_op.setdefault((src, op), {"n": 0, "raw_errs": 0, "true_errs": 0, "ms": 0.0, "tok": 0.0})
        o["n"] += 1
        o["raw_errs"] += is_raw_err
        o["true_errs"] += is_true_err
        o["ms"] += float(r["duration_ms"])
        o["tok"] += float((r["bytes_in"] or 0) + (r["bytes_out"] or 0)) / 4.0

    win_tag = f", window=last_{args.tail}" if args.tail else ""
    print(f"=== 1. SURFACE COMPARISON (rows={len(all_rows)}, backfilled={backfilled}{win_tag}) ===")
    tot_calls = 0
    tot_raw = 0
    tot_true = 0
    tot_tokens = 0
    for src, s in sorted(by_src.items(), key=lambda kv: -kv[1]["n"]):
        n = s["n"]
        raw_pct = 100.0 * s["raw_errs"] / n
        true_pct = 100.0 * s["true_errs"] / n
        tok_in = (s["bi"] / 4.0) / n
        tok_out = (s["bo"] / 4.0) / n
        tot_tok = int((s["bi"] + s["bo"]) / 4.0)
        tot_calls += n
        tot_raw += s["raw_errs"]
        tot_true += s["true_errs"]
        tot_tokens += tot_tok
        print(
            f"  {src:12s} | calls={n:4d} | raw_err={s['raw_errs']:2d} ({raw_pct:4.1f}%) | "
            f"true_err={s['true_errs']:2d} ({true_pct:4.1f}%) | avg_ms={s['ms']/n:8.2f} | "
            f"tok_in={tok_in:6.1f} tok_out={tok_out:6.1f} | total_tok={tot_tok}"
        )
    print(
        f"  {'TOTAL':12s} | calls={tot_calls:4d} | raw_err={tot_raw:2d} | "
        f"true_err={tot_true:2d} | total_tok={tot_tokens}"
    )

    print("\n=== 2. 4-CLASS OUTCOME TAXONOMY ===")
    tot = max(1, len(all_rows))
    for k in ("ok", "expected_diagnostic", "recoverable_op_error", "genuine_failure"):
        print(f"  {k:22s}: {outcomes[k]:4d} ({100.0 * outcomes[k] / tot:5.2f}%)")

    ts = summarize_tasks(all_rows)
    print("\n=== 3. PER-TASK EFFICIENCY (USER_EXPLICIT turns) ===")
    if ts["n_tasks"]:
        print(
            f"  tasks={ts['n_tasks']} (unmapped_rows={ts['unmapped_rows']}) | "
            f"calls/task: avg={ts['avg_calls_per_task']} p50={ts['p50_calls_per_task']} max={ts['max_calls_per_task']} | "
            f"tok/task: avg={ts['avg_tok_per_task']} p50={ts['p50_tok_per_task']} max={ts['max_tok_per_task']}"
        )
        print(
            f"  clean_tasks={ts['clean_tasks']} (avg {ts['clean_avg_calls']} calls, {ts['clean_avg_tok']} tok) | "
            f"errored_tasks={ts['errored_tasks']} (avg {ts['errored_avg_calls']} calls, {ts['errored_avg_tok']} tok)"
        )
    else:
        print(f"  no transcript-mapped tasks (unmapped_rows={ts['unmapped_rows']})")

    print("\n=== 4. FRICTION HOTSPOTS (True Errors & Token Overhead) ===")
    hot = sorted(by_op.items(), key=lambda kv: (-kv[1]["true_errs"], -kv[1]["tok"]))[:15]
    for (src, op), o in hot:
        n = o["n"]
        print(
            f"  {src:12s} | {op:36s} | n={n:3d} true_err={o['true_errs']:2d} (raw={o['raw_errs']:2d}) | "
            f"avg_ms={o['ms']/n:9.2f} | avg_tok={o['tok']/n:7.1f} | tot_tok={int(o['tok']):6d}"
        )

    has_sg = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='shadow_geode_log'"
    ).fetchone()
    if has_sg:
        sg_rows = conn.execute(
            "SELECT * FROM shadow_geode_log ORDER BY id DESC"
        ).fetchall()
        if sg_rows:
            n_sg = len(sg_rows)
            n_err = sum(1 for r in sg_rows if r["error"])
            t1 = sum(int(r["top1_agree"]) for r in sg_rows)
            hg = sum(int(r["hybrid_geode_agree"]) for r in sg_rows)
            ov = sum(float(r["overlap_at_k"]) / max(1, int(r["k"])) for r in sg_rows)
            gms = sorted(float(r["geode_ms"]) for r in sg_rows)
            mms = sorted(float(r["minilm_ms"]) for r in sg_rows)
            print("\n=== 5. LIVE SHADOW GEODE VS MINILM / HYBRID ===")
            print(
                f"  queries={n_sg} errs={n_err} | vec_top1_agree={100.0*t1/n_sg:.1f}% | "
                f"hybrid_geode_agree={100.0*hg/n_sg:.1f}% | mean_overlap@k={100.0*ov/n_sg:.1f}% | "
                f"geode_p50={gms[n_sg//2]:.2f}ms minilm_p50={mms[n_sg//2]:.2f}ms"
            )
            diffs = [r for r in sg_rows if not r["top1_agree"]][:5]
            for r in diffs:
                print(
                    f"    diff q={r['query_preview']!r} | geode={r['geode_top1']} | "
                    f"minilm={r['minilm_top1']} | lex={r['lexical_top1']}"
                )


if __name__ == "__main__":
    main()
