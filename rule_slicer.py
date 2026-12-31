"""Dry P4.2 Dynamic Rule Slicer — Static Core Invariants + Path/Trigger-Scoped Slices."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Tuple


AGENTS_MD = Path(os.environ.get(
    "ASTHENOS_AGENTS_MD",
    str(Path.home() / ".config/asthenos/AGENTS.md"),
))

STATIC_CORE_INVARIANTS = """<!-- Asthenos V2 Static Core Invariants (KV-Cache Stable) -->
- Never kill by broad pkill -f pattern; use exact PID or pidfile.
- Crucible Universal Core: verify against known-correct ORACLE, test adversarial boundaries, run LOODA/REPLAY after edits, fix the CLASS (EXTERMINATE), verify on fresh artifacts, never ship past a failing gate.
- Fail loudly at trust boundaries; never print live secrets; never bypass access/sandbox/CAPTCHA controls.
"""


def parse_agents_slices(agents_path: Path = AGENTS_MD) -> Dict[str, str]:
    raw = agents_path.read_text(encoding="utf-8")
    parts = raw.split("<!-- rule: ")
    slices: Dict[str, str] = {}
    for part in parts[1:]:
        header, _, body = part.partition(" -->")
        slices[header.strip()] = body.strip()
    return slices


SLICE_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("bbq-engine.md", re.compile(r"DinnerBell-BBQ-Dev|dppr_cuda|engine_bridge", re.I)),
    ("hid-bridge.md", re.compile(r"hid_bridge|hid_shot|asthenos_hid\.sock", re.I)),
    ("loer-directives.md", re.compile(r"\.loer\b|loer_runtime|echelon|warrior", re.I)),
    ("physics-scripts.md", re.compile(r"physics|geode|samia|stam[-_/]tide|t2t|wavelet|ising", re.I)),
    ("crucible-discipline.md", re.compile(r"ubeloer|mantle|sigil|anvil|crucible|bootstrap/tests|compiler|codegen|security|audit|auth", re.I)),
    ("workspace-layout.md", re.compile(r"git clone|\bclone\b|scratch|worktree|Workspace/|\brepos?\b|reorgani[sz]e", re.I)),
]


def select_slices(
    slices: Dict[str, str],
    *,
    target_paths: List[str] | None = None,
    command_text: str = "",
    is_opaque_exec: bool = False,
) -> Tuple[List[str], str]:
    """Select rule slices based on actual target paths; conservative fallback on opaque exec."""
    if is_opaque_exec and not target_paths:
        # Conservative fallback: include crucible + pkill when target cannot be statically resolved
        chosen = [k for k in ("crucible-discipline.md", "pkill-discipline.md") if k in slices]
        return chosen, "opaque_conservative_fallback"

    haystack = " ".join(target_paths or []) + " " + command_text
    chosen: List[str] = []
    for name, rx in SLICE_RULES:
        if name in slices and rx.search(haystack):
            chosen.append(name)
    if "pkill" in haystack or "kill" in haystack:
        if "pkill-discipline.md" in slices and "pkill-discipline.md" not in chosen:
            chosen.append("pkill-discipline.md")
    return chosen, "target_matched"


def main() -> None:
    slices = parse_agents_slices()
    full_bytes = AGENTS_MD.stat().st_size
    core_bytes = len(STATIC_CORE_INVARIANTS.encode("utf-8"))

    scenarios = [
        ("1. Ordinary Asthenosphere doc edit", ["docs/HARNESS_V2.md"], "", False),
        ("2. DinnerBell BBQ edit", ["Desktop/DinnerBell-BBQ-Dev/src/engine/dppr_cuda.cu"], "", False),
        ("3. HID Bridge edit", ["Asthenosphere/tools/hid_bridge/hid_bridge.py"], "", False),
        ("4. Mantle compiler + Crucible", ["mantle/mantle_primitives/self_compiler/bootstrap/encoder.ub"], "", False),
        ("5. Opaque bash/execute (no paths)", [], "python3 unknown_script.py", True),
    ]

    print(f"=== P4.2 DYNAMIC RULE SLICING BENCHMARK ===")
    print(f"Control AGENTS.md (every turn): {full_bytes:6d} bytes (~{full_bytes // 4} tokens)")
    print(f"V2 Static Core Invariants:      {core_bytes:6d} bytes (~{core_bytes // 4} tokens)\n")

    for label, paths, cmd, opaque in scenarios:
        chosen, mode = select_slices(slices, target_paths=paths, command_text=cmd, is_opaque_exec=opaque)
        dyn_bytes = sum(len(slices[k].encode("utf-8")) for k in chosen)
        total_bytes = core_bytes + dyn_bytes
        pct = 100.0 * total_bytes / full_bytes
        print(f"  {label:36s} -> total={total_bytes:6d} B ({pct:5.1f}% of control) | mode={mode} | slices={chosen}")


if __name__ == "__main__":
    main()
