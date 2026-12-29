# Contributing to Asthenos Beyond

Follow the [shared Asthenosphere contribution standards](https://github.com/theasthenosphere/.github/blob/main/CONTRIBUTING.md). This project's documented authority and data boundaries take precedence.

## Scope

Changes to the hybrid MCP surface, operation registry, Code Mode execution, memory, IPC, daemon, or telemetry must preserve the intended execution-authority checks.

- Keep the manifest, operation definitions, and guard behavior consistent.
- Exercise allowed and denied operations with synthetic inputs and disposable state. Do not weaken approval, sandbox, or data-access boundaries simply to make a test pass.
- Distinguish dry, shadow, integration, and live modes in results. Do not claim live performance or security from dry fixtures.
- Do not commit private memory stores, rule files, model weights, credentials, or operational logs.

## Verification

Use a disposable workspace and the documented test environment. Run the relevant tests in [README.md](README.md), including:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q
```

State whether optional sandbox, daemon, model, or backend dependencies were available and which tests skipped. For policy changes, include a negative test or independent reproduction of the boundary, not just a success case.

The repository's license and third-party notices remain in effect.
