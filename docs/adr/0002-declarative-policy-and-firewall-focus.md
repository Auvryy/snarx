# ADR 0002: Declarative Policy Engine & MCP Firewall Focus for v1

- **Status:** Proposed
- **Date:** 2026-12-02

## Context

The initial `snarx` vision spanned four substantial subsystems:
1. A fail-closed Linux sandbox (`packages/sandbox-rs`)
2. A live MCP stdio proxy (`packages/cli`)
3. Four third-party agent transcript importers (Claude Code, Codex CLI, `agy`, Gemini CLI)
4. An offline browser workbench (`apps/web`) embedding a QuickJS-NG WASM worker and a `127.0.0.1` HTTP bridge

Reviewing this scope revealed three architectural risks:
- **Alert-only proxying is insufficient:** Logging warnings to `stderr` does not stop a live MCP rug pull or credential read when an MCP host runs servers in the background.
- **Policy drift & extra attack surface:** Running user-authored JavaScript in QuickJS-NG WASM in `apps/web` creates a separate policy language from `packages/cli`, adds WASM/worker complexity, and pushes the `< 600 KB` gzipped bundle budget. Likewise, a `127.0.0.1` CLI-to-browser bridge introduces DNS-rebinding/CSRF surface where drag-and-drop already works.
- **Unbounded maintenance:** Tracking four fast-changing third-party agent log formats and building a DAG simulator before the core firewall and sandbox are complete risks stalling `v0.1.0`.

## Decision

For `v0.1.0`, `snarx` focuses on **one choke point** (the agent ↔ MCP boundary) and **one declarative policy format** (`snarx.policy.json`):

1. **Unified Declarative Policy Engine (`packages/core`):**
   - Policy evaluation lives in `packages/core` as pure TypeScript over a typed declarative schema (`snarx.policy.json`).
   - The exact same evaluator powers live blocking in `snarx proxy`, offline counterfactual replay in `snarx replay`, and the browser policy editor in `apps/web`.
2. **No QuickJS-NG WASM or Localhost HTTP Bridge in v1:**
   - `apps/web` starts fresh and loads user `.snarx` bundles via drag-and-drop or file selection, evaluating declarative policies directly with `@snarx/core`.
   - This eliminates WASM worker isolation edge cases and localhost DNS-rebinding/CSRF risks while keeping the static bundle small.
3. **Active Enforcement + Fail-Closed Sandbox First:**
   - `snarx proxy` upgrades from alert-only logging to `enforce` / `audit` modes with inspect-before-forward ordering and crash-safe NDJSON journaling.
   - `packages/sandbox-rs` implements real `bwrap` + Landlock presets (`strict`, `workspace`, `readonly`) before expanding to third-party transcript scrapers.

## Consequences

- **Positive:** Zero policy drift between CLI and browser; smaller attack surface; dramatically tighter path to a trustworthy `v0.1.0` release.
- **Negative:** Custom arbitrary JS policy scripts are deferred; users rely on declarative rules in `snarx.policy.json` (which can be revisited in a future ADR if a clear need emerges).
- **Reversible:** If programmatic JS rules or a local bridge are later needed, they can be introduced as additive features without breaking `.snarx` bundles or `snarx.policy.json`.
