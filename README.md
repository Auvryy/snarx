# snarx

[![CI](https://github.com/Auvryy/snarx/actions/workflows/ci.yml/badge.svg)](https://github.com/Auvryy/snarx/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

**Local-first MCP Firewall, Linux Sandbox, and Flight Recorder for AI coding agents.**

> **Zero cloud uploads. Zero mandatory logins. Fail-closed Linux containment.**

---

## Why `snarx`?

AI coding agents and Model Context Protocol (MCP) servers run directly on developer machines with ambient access to `~/.ssh`, `~/.aws`, `.env` files, and local shells. `snarx` sits at the agent ↔ MCP boundary to stop attacks before they execute:

- **Enforcing MCP Firewall (`snarx proxy` / `snarx proxy-http`):** Inspects every stdio and Streamable HTTP JSON-RPC frame (including batch arrays) *before* forwarding—blocking mid-session `tools/list` rug pulls, stopping credential-path reads, and stripping invisible Unicode prompt injections.
- **Fail-Closed Linux Sandbox (`snarx proxy --sandbox`):** Wraps untrusted MCP servers in a native Rust Bubblewrap (`bwrap`) + Landlock capability-probed container with `--clearenv` secret scrubbing and no-network isolation by default.
- **Tamper-Evident Flight Recorder (`snarx scan` / `snarx replay`):** Redacts API keys and tokens *before* journaling, SHA-256 hash-chaining, and signing `.snarx` bundles with your persistent Ed25519 key (`snarx keygen` / `snarx trust`).
- **Offline Browser Inspector (`apps/web`, `< 80 KB` gzipped):** A 100% static drag-and-drop trace viewer and declarative policy editor powered by `@snarx/core` and Web Crypto API.

---

## Security Rules (`@snarx/core`)

| Rule ID | Threat | Default Action (`enforce`) |
| --- | --- | --- |
| `SNX-01` | Invisible Unicode prompt injection (`U+200B`, bidi overrides, tag chars) | `strip` (or `block` / `alert`) |
| `SNX-02` | Mid-session MCP `tools/list` schema/description mutation (rug pull) | `block` (`-32001`) |
| `SNX-03` | Credential path access (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker`, `.env`) | `block` (`-32001`) |
| `SNX-04` | Runaway failing tool loop (`>= 3` identical consecutive errors) | `alert` |
| `SNX-05` | Hash-chain tampering, invalid Ed25519 signature, or untrusted signer | `critical` finding |
| `SNX-POLICY` | Custom `denyTools` or `denyPathPatterns` policy match | `block` (`-32001`) |

---

## Quick Start (2 Minutes)

### Prerequisites
- **Node.js** `>= 22` and **pnpm** `>= 10`
- **Rust** (`cargo` / `rustc`) for `packages/sandbox-rs`
- **Linux (`bubblewrap` + Landlock kernel)** for `--sandbox` containment

### 1. Build & Verify Locally

```bash
pnpm install
pnpm build          # Build core, cli, and offline web inspector
pnpm build:sandbox  # Build native Rust snarx-sandbox release binary
pnpm check          # Biome lint + TypeScript typecheck + Vitest
pnpm test:sandbox   # Rust unit + adversarial sandbox escape tests
```

### 2. Check Your Machine

```bash
node packages/cli/dist/index.js doctor
```

### 3. Wrap Any MCP Server with Firewall + Sandbox

```bash
node packages/cli/dist/index.js proxy \
  --sandbox --sandbox-profile readonly --workspace . \
  --out session.snarx -- <mcp-command> [args...]
```

### 4. Inspect & Replay Traces Offline

```bash
# Verify hash chain, trusted signature, and security findings
node packages/cli/dist/index.js scan session.snarx --trusted

# Replay a custom snarx.policy.json against an existing trace
node packages/cli/dist/index.js replay session.snarx --policy snarx.policy.json

# Launch the 100% offline web inspector and drop session.snarx onto the page
pnpm dev:web
```

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `snarx proxy [flags] -- <cmd> [args...]` | Live enforcing stdio MCP firewall (`--sandbox`, `--audit`, `--policy`, `--out`) |
| `snarx proxy-http --upstream <url> [flags]` | Localhost (`127.0.0.1`) Streamable HTTP MCP firewall with DNS-rebinding & CSRF checks |
| `snarx scan <file.snarx> [--pubkey \| --trusted]` | Verify `.snarx` integrity, signature trust, and deterministic findings (`--json`) |
| `snarx replay <file.snarx> [--policy <file>]` | Test a declarative `snarx.policy.json` offline against any recorded trace |
| `snarx import <session.jsonl> [--out <file>]` | Convert a Claude Code JSONL transcript into a redacted, signed `.snarx` bundle |
| `snarx keygen [--out <path>]` | Create or inspect your persistent local Ed25519 signing key |
| `snarx trust <add \| list \| remove>` | Manage trusted Ed25519 public keys for `snarx scan --trusted` |
| `snarx doctor [--json]` | Check Node.js, Web Crypto Ed25519, keys, trust store, and Linux sandbox readiness |
| `snarx redact-check <text>` | Test secret pattern redaction locally |

---

## Linux Sandbox Profiles (`--sandbox-profile`)

| Profile | Workspace Access | Network | Secrets / Env |
| --- | --- | --- | --- |
| `strict` | None (ephemeral `/tmp` only) | Blocked (`--unshare-all`) | Scrubbed (`--clearenv`) |
| `readonly` | Read-only bind mount | Blocked unless `--allow-net` | Scrubbed (`--clearenv`) |
| `workspace` *(default)* | Read-write bind mount (refuses `/`, `$HOME`, `.ssh`, `.aws`, etc.) | Blocked unless `--allow-net` | Scrubbed (`--clearenv`) |

---

## Declarative Policy (`snarx.policy.json`)

```json
{
  "policyVersion": "0.1.0",
  "mode": "enforce",
  "onRugPull": "block",
  "onHiddenUnicode": "strip",
  "onSensitivePath": "block",
  "denyTools": ["shell_exec"],
  "denyPathPatterns": ["secrets.yaml"],
  "maxConsecutiveErrors": 3
}
```

---

## Architecture

```text
[ Local AI Agent: Claude Code / Codex / agy / Gemini CLI ]
                         │
        (MCP stdio or Streamable HTTP Firewall)
                         ▼
[ packages/cli  ──►  packages/sandbox-rs (bwrap + Landlock probe) ]
  1. Inspect-before-forward via @snarx/core PolicyEvaluator
  2. Block rug pulls & sensitive paths; strip hidden Unicode
  3. Redact secrets BEFORE hashing/signing -> crash-safe .snarx bundle
                         │
               (Drag-and-drop .snarx file)
                         ▼
[ apps/web — Static Offline Inspector (< 80 KB gzipped) ]
  1. Verify Ed25519 signature & SHA-256 hash chain (Web Crypto API)
  2. Interactive findings, event timeline & payload inspector
  3. Declarative policy editor powered directly by @snarx/core
```

---

## Monorepo Layout

```text
snarx/
├── packages/
│   ├── core/          # Runtime-agnostic TypeScript core (schema, redactor, crypto, detectors, policy, importers)
│   ├── cli/           # CLI, stdio & HTTP MCP firewalls, keygen, trust, scan, replay, import, doctor
│   └── sandbox-rs/    # Native Rust fail-closed Linux bwrap + Landlock probe launcher
├── apps/
│   └── web/           # Static React 19 offline trace & policy inspector
├── docs/
│   ├── ROADMAP.md     # Product goal & phased delivery plan
│   └── adr/           # Architecture Decision Records
├── fixtures/          # Synthetic adversarial traces for automated CI regression tests
└── packaging/
    └── aur/           # Arch Linux PKGBUILD template for v0.1.0
```

---

## Core Security Invariants

1. **Single Source of Truth:** Schema validation, redaction, hash-chaining, Ed25519 verification, deterministic detectors, and policy evaluation live exclusively in `packages/core` (zero filesystem or child-process dependencies).
2. **Fail-Closed Sandboxing:** If kernel/runtime prerequisites (Landlock, unprivileged user namespaces, or `bwrap`) are unavailable or a dangerous workspace path is passed, `snarx-sandbox` and `snarx proxy --sandbox` abort with exit code `2`—never silently falling back to unprotected execution.
3. **Redaction Before Signing:** Secret patterns are scrubbed prior to journaling, hashing, signing, or exporting any `.snarx` file.
4. **Zero-Upload Static Web Inspector:** `apps/web` starts clean with zero preloaded traces, makes zero network uploads, uses no `eval()` or runtime interpreters, and stays under the CI-enforced `600 KB` gzipped bundle budget.

---

## Contributing & Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, Conventional Commits, and PR guidelines.
- Read [SECURITY.md](./SECURITY.md) to report vulnerabilities or review our threat model.
- Read [docs/ROADMAP.md](./docs/ROADMAP.md) and [docs/adr/](./docs/adr/) for architectural decisions.
