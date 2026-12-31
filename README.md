# asthenos-beyond

Hybrid MCP tool surface for memory, IPC, distillation, workspace search, and
sandboxed code execution. It exposes a small set of static verbs plus a
`search`/`execute` Code Mode pair, backed by an operation registry and
execution-authority checks in `manifest.json` and `asthenos_guard.py`.

## Files

- `mcp_stdio_server.py` — stdio MCP server and tool definitions.
- `code_mode_mcp.py` — Code Mode broker (`search`, `execute`), sandbox runner,
  and `ParentMCPBroker`.
- `asthenos_sdk.py` — dry state store, memory/IPC backends, execution authority.
- `asthenos_guard.py` — canonical operation registry, impact classes, approval
  grants, and policy errors.
- `asthenos_daemon.py` — dry Unix-socket JSON-RPC daemon for warm state.
- `manifest.json` — runtime/data-plane/operation policy manifest.
- `rule_slicer.py` — optional section slicer for an `AGENTS.md`-style rule file.
- `geode_shadow.py` — optional shadow vector index using a local GEODE bundle.
- `shadow_vanilla_telemetry.py`, `compare_telemetry.py` — telemetry collection
  and shadow-vs-vanilla comparison helpers.
- `bench_compare.py`, `bench_retrieval_3way.py` — local benchmark scripts.
- `test_oracle_adversarial.py`, `test_telemetry_and_compact_fs.py`,
  `test_geode_shadow.py`, `test_daemon_dry.py`, `test_mcp_stdio_dry.py` — tests
  and local integration checks.

## MCP tools

Narrow verbs:

- `mem_search`, `mem_read`, `mem_recall_chain`, `mem_write_propose`,
  `mem_get_mutation_status`
- `ipc_unread`, `ipc_post`
- `distill`

Code Mode tools:

- `search` — discover operations from the manifest by query.
- `execute` — run a Python snippet against the SDK inside a bounded sandbox when
  available (`bwrap` and, optionally, `systemd-run --user --scope`).

## Requirements

- Python 3.10+
- `mcp` (FastMCP stdio server), `numpy`
- Optional: `bwrap` for sandboxed `execute()`; `systemd-run --user` for cgroup
  limits (`MemoryMax=256M`, `TasksMax=32`)
- Optional: [STAM/TIDE](https://github.com/theasthenosphere/stam-tide) for live
  memory search; without it the server uses the dry state store. Its distribution
  and import package are currently named `samia` for compatibility.
- Optional: `tokenizers` plus a GEODE embed bundle for `geode_shadow.py`

## Run

```sh
python3 mcp_stdio_server.py
```

The server reads configuration from the environment:

- `ASTHENOS_RUNTIME` — runtime name (default `antigravity`)
- `ASTHENOS_SESSION_ID` — session id (default `shadow_<runtime>`)
- `ASTHENOS_WORKSPACE` — workspace root (default current directory)
- `ASTHENOS_DRY_DB` — dry state SQLite path
- `ASTHENOS_DRY_LIVE_STAM_TIDE` — `1` enables the live STAM/TIDE backend
  when installed; defaults to `1` if neither this nor the legacy
  `ASTHENOS_DRY_LIVE_SAMIA` is set. The older variable remains supported.
  Conflicting enable/disable values are rejected.
- `ASTHENOS_SHADOW_MODE` — `1` enables shadow-mode behavior
- `ASTHENOS_GEODE_MODE` — `off` (default), `shadow`, or `primary`
- `ASTHENOS_GEODE_BUNDLE` — GEODE embed bundle directory
- `ASTHENOS_GEODE_SHADOW_DIR` — shadow index directory
- `ASTHENOS_MEMORY_DIR`, `ASTHENOS_MEMORY_TOOLS`, `ASTHENOS_COLLAB_PY` — optional
  paths for live memory and IPC backends

The Python constructor keyword `use_live_samia` and result backend tags
`samia_live` and `samia_live+geode_c` are retained wire/API identifiers for
existing clients, not project branding.
- `ASTHENOS_AGENTS_MD` — optional rule file used by `rule_slicer.py`

## Tests

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q
```

Sandbox tests skip when `bwrap` cannot create a user namespace; GEODE shadow
tests skip unless a bundle and shadow index are present. The scripts with a
`main()` entry point (for example `test_mcp_stdio_dry.py`) are local integration
checks that require the optional backends they exercise.

## Scope

This repository contains code and tests only. It does not include a memory
store, rule files, model weights, or credentials.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
