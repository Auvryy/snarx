# snarx Roadmap & Refined Product Goal

## North Star

**`snarx` is a local-first MCP Firewall, Linux Sandbox, and Flight Recorder for AI coding agents.**

Rather than splitting effort across four loosely connected tools, `snarx` focuses on **one choke point** (the agent ↔ MCP boundary) and **one declarative policy format** (`snarx.policy.json`) evaluated identically by `packages/core` across live proxying, CLI replay, and the offline web inspector.

---

## Core Pillars

1. **Live Enforcing MCP Firewall (`snarx proxy`)**
   - Supports `enforce` (blocking) and `audit` (alert-only) modes.
   - Rejects mutated `tools/list` schemas (rug pulls), denies `tools/call` and `resources/read` requests targeting sensitive paths, and strips or blocks hidden Unicode *before* forwarding frames to the agent.
2. **Fail-Closed Linux Sandbox (`packages/sandbox-rs`)**
   - Minimal, auditable Rust launcher combining Bubblewrap (`bwrap`) and Landlock LSM.
   - Ships three explicit containment presets (`strict`, `workspace`, `readonly`) plus `--no-net`.
   - Aborts with exit code `2` and clear remediation guidance if kernel prerequisites are missing.
3. **Crash-Safe Flight Recorder & Offline Policy Replay (`snarx scan` / `snarx replay`)**
   - Streams redacted events to an incremental NDJSON journal during proxy sessions so traces survive `SIGKILL` or crashes, sealing into a `.snarx` bundle on exit.
   - Supports persistent local Ed25519 signing keys (`~/.config/snarx/`) so bundle verification proves real provenance against a trusted public key.
   - Replays new declarative policies against historical `.snarx` traces offline without spending API tokens.
4. **Thin Offline Static Web Viewer (`apps/web`)**
   - Zero-login, drag-and-drop `.snarx` inspector + declarative policy editor powered by `@snarx/core`.
   - Shows *Original vs. Would-Have-Blocked* events side-by-side.
   - Drops QuickJS-NG WASM and the localhost HTTP bridge from v1 to eliminate unnecessary attack surface and stay well under the `< 600 KB` gzipped bundle budget.

---

## Phased Delivery Plan

### Phase 0 — Merge & Harden Existing Foundation
- Merge `feat/cli-proxy-and-scan` into `main` via Pull Request.
- Fix known gaps in `packages/core` and `packages/cli`:
  - Switch `proxy.ts` to **inspect-before-forward** with sequential frame processing so alerts and blocking decisions happen before bytes reach the agent or server.
  - Decode JSON payloads before running `SNX-01` invisible Unicode detection (closing JSON `\u200b` escape bypasses).
  - Tighten `parseBundle()` runtime validation (`redacted`, `redactedCount`, `signature`, `source`, and `kind` fields).
  - Expand secret redaction patterns (`sk_live_`, JWTs, Slack `xoxb-`, npm `npm_`, HuggingFace `hf_`) and `SNX-03` credential path coverage (`/Users/<name>/.ssh`, `~/.kube`, `~/.docker/config.json`, `~/.npmrc`, `~/.git-credentials`, `/proc/self/environ`, path traversal).
  - Add persistent local Ed25519 key support (`~/.config/snarx/`) for meaningful bundle provenance.
  - Enforce the `< 600 KB` gzipped web bundle-size check in `.github/workflows/ci.yml`.

### Phase 1 — Real MCP Firewall (`packages/core` + `packages/cli`)
- Define a typed declarative policy schema (`snarx.policy.json`) and deterministic evaluator in `packages/core` (`mode: "enforce" | "audit"`, `onRugPull`, `onHiddenUnicode`, `denyPaths`, `denyTools`, `maxConsecutiveErrors`).
- Upgrade `snarx proxy` to enforce policy live, returning compliant JSON-RPC error responses when blocking calls or mutated schemas.
- Cover additional MCP attack surfaces: `resources/read`, `prompts/get`, and `notifications/tools/list_changed`, plus live `SNX-03` path checks.
- Add crash-safe incremental NDJSON journaling during proxy runs, sealed into `.snarx` on exit.
- Implement `snarx replay --policy <file> <trace.snarx>` for offline counterfactual policy testing.

### Phase 2 — Real Fail-Closed Linux Sandbox (`packages/sandbox-rs`)
- Implement actual `bwrap` + Landlock containment in `snarx-sandbox` with `strict`, `workspace`, and `readonly` presets and `--no-net`.
- Wire `--sandbox` into `snarx proxy` (never silently falling back to unprotected execution).
- Add adversarial escape integration tests spawning hostile scripts inside `snarx-sandbox` that attempt to read a dummy `~/.ssh/id_rsa`, write outside the workspace, and open an outbound socket—asserting all three fail.

### Phase 3 — Thin Offline Web Inspector (`apps/web`)
- Implement drag-and-drop `.snarx` loading and preloaded adversarial demo fixtures from `fixtures/`.
- Display cryptographic integrity status (SHA-256 hash chain + optional trusted public key verification), event timeline, and security findings.
- Add a declarative policy editor powered directly by `@snarx/core` showing live *Allowed vs. Blocked* diffs.
- Verify `< 600 KB` gzipped production bundle size in CI.

### Phase 4 — Post-`v0.1.0` Expansion
- Streamable HTTP / SSE MCP proxy support for remote or HTTP-based MCP servers.
- Persistent key trust store management (`snarx keygen`, `snarx trust`).
- Optional transcript importer—starting with a single high-value agent format rather than maintaining four moving third-party log schemas at once.
- Arch Linux AUR `PKGBUILD` and `.SRCINFO` in `packaging/aur/` verified in a clean Arch chroot.

---

## Security & Red-Team Verification Rules

1. **Red-team test first:** For every detector, redactor, proxy block, or sandbox rule, write a test that actively tries to bypass it (escaped Unicode, path traversal, live sandbox escape) before implementing the defense.
2. **Delete unnecessary attack surface:** Avoid adding runtime interpreters (QuickJS WASM) or local HTTP bridges unless a concrete workflow cannot be solved statically.
3. **Know the real boundary:** Regexes (`redact.ts`, `SNX-03`) are defense-in-depth and inherently bypassable; OS containment (`packages/sandbox-rs`) and structural protocol pinning (`SNX-02`) are the hard security boundaries.
