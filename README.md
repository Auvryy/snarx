# snarx

[![CI](https://github.com/Auvryy/snarx/actions/workflows/ci.yml/badge.svg)](https://github.com/Auvryy/snarx/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

**Local-first MCP Firewall, Linux Sandbox, and Flight Recorder for AI coding agents.**

> **Zero cloud uploads. Zero mandatory logins. Fail-closed Linux containment.**

---

## Why `snarx`?

Local coding agents and Model Context Protocol (MCP) servers run directly on developer laptops with ambient access to `~/.ssh`, `~/.aws`, `.env`, and local shells. `snarx` gives you:

1. **Enforcing Live MCP Firewall (`snarx proxy`)** — Inspects stdio JSON-RPC frames *before* forwarding: blocks mid-session `tools/list` rug pulls (`SNX-02`), blocks `tools/call` / `resources/read` targeting sensitive credential paths (`SNX-03`), strips or blocks invisible Unicode prompt injections (`SNX-01`), and auto-redacts leaked API keys before writing crash-safe, Ed25519-signed `.snarx` trace bundles.
2. **Fail-Closed Linux Sandbox (`snarx proxy --sandbox`)** — Jails untrusted stdio MCP servers using the native Rust `snarx-sandbox` launcher (`bwrap` + Landlock capability probe) with `strict`, `workspace`, and `readonly` profiles, `--clearenv` secret scrubbing, and default no-network isolation.
3. **Offline Verification & Policy Replay (`snarx scan` / `snarx replay`)** — Verifies SHA-256 hash chains and persistent Ed25519 signatures (`snarx keygen`), runs deterministic security detectors (`SNX-01` through `SNX-05`), and replays new `snarx.policy.json` rules against historical `.snarx` traces offline without spending API tokens.
4. **Thin Offline Web Inspector (`< 600 KB` gzipped)** — Drag-and-drop any `.snarx` bundle into the 100% static browser inspector, verify its SHA-256 hash chain and Ed25519 signature via Web Crypto API, test declarative policies live using the shared `@snarx/core` engine, and export `snarx.policy.json`.

---

## Architecture

```text
[ Local AI Agent: Claude Code / Codex / agy / Gemini CLI ]
                         │
            (MCP stdio Firewall Proxy)
                         ▼
[ packages/cli  ──►  packages/sandbox-rs (bwrap + Landlock probe) ]
  1. Inspect-before-forward via @snarx/core PolicyEvaluator
  2. Block rug pulls & sensitive paths; strip hidden Unicode
  3. Redact secrets BEFORE hashing/signing -> crash-safe .snarx bundle
                         │
               (Drag-and-drop .snarx file)
                         ▼
[ apps/web — Static Offline Inspector (< 600 KB gzipped) ]
  1. Verify Ed25519 signature & SHA-256 hash chain (Web Crypto API)
  2. Interactive findings, event timeline & payload inspector
  3. Declarative policy editor powered directly by @snarx/core
```

---

## CLI Quick Reference

```bash
# Proxy an MCP server with live firewall enforcement + readonly Linux sandbox
snarx proxy --sandbox --sandbox-profile readonly --workspace . --out session.snarx -- <mcp-cmd> [args...]

# Proxy in audit (alert-only) mode with a custom policy
snarx proxy --audit --policy snarx.policy.json -- <mcp-cmd> [args...]

# Run a localhost (127.0.0.1) Streamable HTTP MCP firewall proxy
snarx proxy-http --upstream http://127.0.0.1:3000/mcp --port 8787 --out http-session.snarx

# Verify bundle integrity, trust store membership, and deterministic security findings
snarx scan session.snarx [--pubkey <base64>] [--trusted] [--json]

# Replay a declarative policy offline against an existing trace
snarx replay session.snarx [--policy snarx.policy.json] [--json]

# Import a Claude Code JSONL transcript into a redacted, signed .snarx bundle
snarx import session.jsonl [--source claude-code] [--out imported.snarx]

# Create or inspect the persistent local Ed25519 signing key
snarx keygen [--out <path>]

# Manage trusted Ed25519 public keys for snarx scan --trusted
snarx trust add <name> <base64-pubkey>
snarx trust list
snarx trust remove <name>

# Check Node.js, Web Crypto, signing keys, and Linux sandbox readiness
snarx doctor [--json]
```

---

## Monorepo Layout

```text
snarx/
├── packages/
│   ├── core/          # Runtime-agnostic TypeScript core (schema, redactor, crypto, detectors, policy)
│   ├── cli/           # CLI, enforcing MCP stdio proxy, keygen, scan, replay
│   └── sandbox-rs/    # Native Rust fail-closed Linux bwrap + Landlock probe launcher
├── apps/
│   └── web/           # Static React 19 offline trace & policy inspector
├── docs/
│   ├── ROADMAP.md     # Refined product goal & phased delivery plan
│   └── adr/           # Architecture Decision Records
├── fixtures/          # Synthetic adversarial attack traces for tests & web demos
└── packaging/
    └── aur/           # Arch Linux PKGBUILD (planned for v0.1.0 release)
```

---

## Local Development

### Prerequisites
- **Node.js** `>= 22` and **pnpm** `>= 10`
- **Rust** (`cargo` / `rustc`) for `packages/sandbox-rs`
- **Linux (`bwrap` + Landlock kernel)** for `--sandbox` containment

### Quick Start

```bash
pnpm install
pnpm build          # Build core, cli, and web inspector
pnpm build:sandbox  # Build native Rust snarx-sandbox release binary
pnpm check          # Biome lint + TypeScript typecheck + Vitest
pnpm test:sandbox   # Rust unit + adversarial sandbox escape tests
pnpm dev:web        # Launch the offline browser inspector locally
```

---

## Core Security Invariants

1. **Single Source of Truth:** Schema validation, redaction, hash-chaining, Ed25519 verification, deterministic detectors, and declarative policy evaluation live exclusively in `packages/core` (zero filesystem or child-process dependencies).
2. **Fail-Closed Sandboxing:** If kernel/runtime containment prerequisites (Landlock, unprivileged user namespaces, or `bwrap`) are unavailable, `snarx-sandbox` and `snarx proxy --sandbox` abort with exit code `2` and explicit remediation steps—never silently falling back to unprotected execution.
3. **Redaction Before Signing:** Secret patterns are scrubbed prior to journaling, hashing, signing, or exporting any `.snarx` file.
4. **Zero-Upload Static Web Inspector:** `apps/web` runs 100% offline in the browser with no `eval()`, no runtime script interpreters, no local HTTP bridge, and a CI-enforced `< 600 KB` gzipped bundle budget.

---

## Contributing & Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, Conventional Commits, and PR guidelines.
- Read [SECURITY.md](./SECURITY.md) to report vulnerabilities or review our threat model.
- Read [docs/ROADMAP.md](./docs/ROADMAP.md) and [docs/adr/](./docs/adr/) for architectural decisions.
