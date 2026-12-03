# Changelog

All notable changes to **snarx** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial monorepo scaffold (`packages/core`, `packages/cli`, `packages/sandbox-rs`, `apps/web`).
- Project governance documentation (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `docs/ROADMAP.md`, `docs/adr/`).
- `packages/core`: canonical `.snarx` v0.1.0 schema, recursive secret redactor, SHA-256 hash chaining, Ed25519 Web Crypto signing/verification, deterministic detectors (`SNX-01`–`SNX-05`), declarative `SnarxPolicy` + `replayBundle` engine, and Claude Code JSONL transcript normalizer.
- `packages/cli`: inspect-before-forward MCP stdio firewall (`snarx proxy`), Streamable HTTP MCP firewall (`snarx proxy-http`), persistent trust store (`snarx trust add/list/remove`), `snarx import`, `snarx scan [--pubkey] [--trusted]`, `snarx replay [--policy]`, `snarx keygen`, `snarx doctor`, crash-safe NDJSON journaling, JSON-RPC batch & CSRF hardening, and `--sandbox` integration.
- `packaging/aur`: Arch Linux `PKGBUILD` template for `v0.1.0`.
- `packages/sandbox-rs`: fail-closed Linux `bwrap` + Landlock probe launcher with `strict`, `workspace`, and `readonly` profiles, `--clearenv`, no-net default, and adversarial escape tests.
- `apps/web`: clean, fresh-start offline React 19 trace & policy inspector with drag-and-drop `.snarx` loading, trusted key pinning, and declarative policy editor (zero preloaded demos).
- GitHub Actions CI workflow (Biome lint, TypeScript typecheck, Vitest, Rust cargo check/test, and `< 600 KB` gzipped web bundle-size gate).
