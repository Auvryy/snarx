#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import {
  DEFAULT_POLICY,
  SNARX_SCHEMA_VERSION,
  type SnarxPolicy,
  parsePolicy,
  redactSecrets,
} from "@snarx/core";
import { executeDoctor } from "./doctor.js";
import { startHttpProxy } from "./http-proxy.js";
import { type ImportSource, executeImport } from "./import.js";
import { defaultSigningKeyPath, loadOrCreateSigningKey } from "./keys.js";
import { runProxy } from "./proxy.js";
import { executeReplay } from "./replay.js";
import type { SandboxConfig, SandboxProfile } from "./sandbox.js";
import { executeScan } from "./scan.js";
import { addTrustedKey, defaultTrustStorePath, loadTrustStore, removeTrustedKey } from "./trust.js";

function printHelp(): void {
  console.log(`snarx v${SNARX_SCHEMA_VERSION} — Local-first AI agent security sandbox & debugger

Usage:
  snarx scan <file.snarx> [--pubkey <base64>] [--trusted] [--trust-store <path>] [--json]
      Verify bundle integrity and run deterministic security detectors.

  snarx replay <file.snarx> [--policy <policy.json>] [--json]
      Replay a declarative policy against an existing .snarx trace offline.

  snarx import <transcript.jsonl> [--source claude-code] [--out <file.snarx>] [--key <path>] [--ephemeral-key] [--no-sign]
      Import a Claude Code JSONL transcript into a redacted, signed .snarx bundle.

  snarx proxy [--out <file.snarx>] [--server <name>] [--policy <policy.json>] [--audit] [--sandbox] [--sandbox-profile <strict|workspace|readonly>] [--workspace <dir>] [--allow-net] [--key <path>] [--ephemeral-key] [--no-sign] -- <mcp-cmd> [args...]
      Transparently wrap a stdio MCP server, enforce security policies live,
      optionally contain it in a fail-closed Linux sandbox, redact secrets,
      and write a signed .snarx trace bundle on exit.

  snarx proxy-http --upstream <url> [--port <port>] [--out <file.snarx>] [--server <name>] [--policy <policy.json>] [--audit] [--key <path>] [--ephemeral-key] [--no-sign]
      Run a localhost (127.0.0.1) Streamable HTTP MCP firewall proxy in front of an upstream MCP URL.

  snarx keygen [--out <path>]
      Create or display the persistent local Ed25519 signing key.

  snarx trust <add|list|remove> [args...] [--trust-store <path>]
      Manage trusted Ed25519 public keys for snarx scan --trusted.

  snarx doctor [--json]
      Check Node.js, Web Crypto Ed25519, signing keys, trust store, and Linux sandbox readiness.

  snarx redact-check <text>
      Verify secret redaction locally.

  snarx --version | --help
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h" || command === "help") {
    printHelp();
    process.exit(0);
  }

  if (command === "--version" || command === "-v") {
    console.log(`snarx v${SNARX_SCHEMA_VERSION}`);
    process.exit(0);
  }

  if (command === "redact-check") {
    const input = args.slice(1).join(" ");
    const result = redactSecrets(input);
    console.log(JSON.stringify(result, null, 2));
    process.exit(0);
  }

  if (command === "doctor") {
    const json = args.slice(1).includes("--json");
    const result = await executeDoctor({ json });
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  }

  if (command === "keygen") {
    const rest = args.slice(1);
    let keyPath = defaultSigningKeyPath();
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--out" && rest[i + 1]) {
        keyPath = rest[i + 1] ?? keyPath;
        i += 1;
      }
    }
    const loaded = await loadOrCreateSigningKey(keyPath);
    console.log(
      JSON.stringify(
        {
          keyPath: loaded.keyPath,
          publicKeyBase64: loaded.publicKeyBase64,
          created: loaded.created,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (command === "trust") {
    const rest = args.slice(1);
    let storePath = defaultTrustStorePath();
    const positional: string[] = [];

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--trust-store" && rest[i + 1]) {
        storePath = rest[i + 1] ?? storePath;
        i += 1;
      } else {
        positional.push(arg);
      }
    }

    const sub = positional[0];
    if (sub === "list") {
      const entries = await loadTrustStore(storePath);
      console.log(JSON.stringify(entries, null, 2));
      process.exit(0);
    }
    if (sub === "add" && positional[1] && positional[2]) {
      const entry = await addTrustedKey(positional[1], positional[2], storePath);
      console.log(JSON.stringify(entry, null, 2));
      process.exit(0);
    }
    if (sub === "remove" && positional[1]) {
      const removed = await removeTrustedKey(positional[1], storePath);
      console.log(JSON.stringify({ removed, name: positional[1] }, null, 2));
      process.exit(removed ? 0 : 1);
    }
    console.error("snarx trust: expected `add <name> <pubkey>`, `list`, or `remove <name>`");
    process.exit(2);
  }

  if (command === "scan") {
    const rest = args.slice(1);
    const json = rest.includes("--json");
    const requireTrusted = rest.includes("--trusted");
    let pubkey: string | undefined;
    let trustStorePath: string | undefined;
    let filePath: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--pubkey" && rest[i + 1]) {
        pubkey = rest[i + 1];
        i += 1;
      } else if (arg === "--trust-store" && rest[i + 1]) {
        trustStorePath = rest[i + 1];
        i += 1;
      } else if (!arg.startsWith("-") && !filePath) {
        filePath = arg;
      }
    }

    if (!filePath) {
      console.error("snarx scan: missing <file.snarx> argument");
      process.exit(2);
    }
    const scanOptions: Parameters<typeof executeScan>[1] = { json, requireTrusted };
    if (pubkey !== undefined) {
      scanOptions.expectedPublicKeyBase64 = pubkey;
    }
    if (trustStorePath !== undefined) {
      scanOptions.trustStorePath = trustStorePath;
    }
    const result = await executeScan(filePath, scanOptions);
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  }

  if (command === "replay") {
    const rest = args.slice(1);
    const json = rest.includes("--json");
    let policyPath: string | undefined;
    let filePath: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--policy" && rest[i + 1]) {
        policyPath = rest[i + 1];
        i += 1;
      } else if (!arg.startsWith("-") && !filePath) {
        filePath = arg;
      }
    }

    if (!filePath) {
      console.error("snarx replay: missing <file.snarx> argument");
      process.exit(2);
    }
    const replayOptions = policyPath !== undefined ? { json, policyPath } : { json };
    const result = await executeReplay(filePath, replayOptions);
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  }

  if (command === "import") {
    const rest = args.slice(1);
    let source: ImportSource = "claude-code";
    let outPath: string | undefined;
    let keyPath: string | undefined;
    let ephemeralKey = false;
    let sign = true;
    let inputPath: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--source" && rest[i + 1]) {
        source = (rest[i + 1] ?? source) as ImportSource;
        i += 1;
      } else if (arg === "--out" && rest[i + 1]) {
        outPath = rest[i + 1];
        i += 1;
      } else if (arg === "--key" && rest[i + 1]) {
        keyPath = rest[i + 1];
        i += 1;
      } else if (arg === "--ephemeral-key") {
        ephemeralKey = true;
      } else if (arg === "--no-sign") {
        sign = false;
      } else if (!arg.startsWith("-") && !inputPath) {
        inputPath = arg;
      }
    }

    if (!inputPath) {
      console.error("snarx import: missing <transcript.jsonl> argument");
      process.exit(2);
    }

    const importOpts: Parameters<typeof executeImport>[1] = { source, sign, ephemeralKey };
    if (outPath !== undefined) importOpts.outPath = outPath;
    if (keyPath !== undefined) importOpts.keyPath = keyPath;

    const result = await executeImport(inputPath, importOpts);
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  }

  if (command === "proxy") {
    const rest = args.slice(1);
    const sepIndex = rest.indexOf("--");
    if (sepIndex === -1 || sepIndex === rest.length - 1) {
      console.error("snarx proxy: expected `-- <mcp-command> [args...]`");
      process.exit(2);
    }

    const flagArgs = rest.slice(0, sepIndex);
    const cmdParts = rest.slice(sepIndex + 1);
    const targetCmd = cmdParts[0];
    if (!targetCmd) {
      console.error("snarx proxy: missing MCP command after `--`");
      process.exit(2);
    }

    let outPath = `snarx-session-${Date.now()}.snarx`;
    let serverName = basename(targetCmd);
    let sign = true;
    let audit = false;
    let policyPath: string | undefined;
    let keyPath: string | undefined;
    let ephemeralKey = false;
    let useSandbox = false;
    let sandboxProfile: SandboxProfile = "workspace";
    let sandboxWorkspace = process.cwd();
    let allowNet = false;

    for (let i = 0; i < flagArgs.length; i++) {
      const flag = flagArgs[i];
      if (flag === "--out" && flagArgs[i + 1]) {
        outPath = flagArgs[i + 1] ?? outPath;
        i += 1;
      } else if (flag === "--server" && flagArgs[i + 1]) {
        serverName = flagArgs[i + 1] ?? serverName;
        i += 1;
      } else if (flag === "--policy" && flagArgs[i + 1]) {
        policyPath = flagArgs[i + 1];
        i += 1;
      } else if (flag === "--key" && flagArgs[i + 1]) {
        keyPath = flagArgs[i + 1];
        i += 1;
      } else if (flag === "--ephemeral-key") {
        ephemeralKey = true;
      } else if (flag === "--no-sign") {
        sign = false;
      } else if (flag === "--audit") {
        audit = true;
      } else if (flag === "--sandbox") {
        useSandbox = true;
      } else if (flag === "--sandbox-profile" && flagArgs[i + 1]) {
        const rawProfile = flagArgs[i + 1];
        if (rawProfile !== "strict" && rawProfile !== "workspace" && rawProfile !== "readonly") {
          console.error(
            `snarx proxy: invalid --sandbox-profile "${String(rawProfile)}" (expected strict, workspace, or readonly)`,
          );
          process.exit(2);
        }
        sandboxProfile = rawProfile;
        useSandbox = true;
        i += 1;
      } else if (flag === "--workspace" && flagArgs[i + 1]) {
        sandboxWorkspace = flagArgs[i + 1] ?? sandboxWorkspace;
        i += 1;
      } else if (flag === "--allow-net") {
        allowNet = true;
      }
    }

    let policy: SnarxPolicy = DEFAULT_POLICY;
    if (policyPath) {
      const rawPolicy = await readFile(policyPath, "utf8");
      const parsedPolicy = parsePolicy(rawPolicy);
      if (!parsedPolicy.ok) {
        console.error(`snarx proxy: invalid policy "${policyPath}" — ${parsedPolicy.error}`);
        process.exit(2);
      }
      policy = parsedPolicy.policy;
    }
    if (audit) {
      policy = { ...policy, mode: "audit" };
    }

    let keyPair: Awaited<ReturnType<typeof loadOrCreateSigningKey>>["keyPair"] | undefined;
    if (sign && !ephemeralKey) {
      const loaded = await loadOrCreateSigningKey(keyPath ?? defaultSigningKeyPath());
      keyPair = loaded.keyPair;
    }

    const proxyOptions: Parameters<typeof runProxy>[0] = {
      command: targetCmd,
      args: cmdParts.slice(1),
      outPath,
      serverName,
      sign,
      policy,
    };
    if (keyPair !== undefined) {
      proxyOptions.keyPair = keyPair;
    }
    if (useSandbox) {
      const sandbox: SandboxConfig = {
        profile: sandboxProfile,
        workspace: sandboxWorkspace,
        allowNet,
      };
      proxyOptions.sandbox = sandbox;
    }

    const exitCode = await runProxy(proxyOptions);
    process.exit(exitCode);
  }

  if (command === "proxy-http") {
    const rest = args.slice(1);
    let upstreamUrl: string | undefined;
    let port = 8787;
    let outPath = `snarx-http-${Date.now()}.snarx`;
    let serverName = "http-mcp";
    let sign = true;
    let audit = false;
    let policyPath: string | undefined;
    let keyPath: string | undefined;
    let ephemeralKey = false;

    for (let i = 0; i < rest.length; i++) {
      const flag = rest[i];
      if (flag === "--upstream" && rest[i + 1]) {
        upstreamUrl = rest[i + 1];
        i += 1;
      } else if (flag === "--port" && rest[i + 1]) {
        const parsedPort = Number.parseInt(rest[i + 1] ?? "", 10);
        if (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
          console.error(`snarx proxy-http: invalid --port "${String(rest[i + 1])}"`);
          process.exit(2);
        }
        port = parsedPort;
        i += 1;
      } else if (flag === "--out" && rest[i + 1]) {
        outPath = rest[i + 1] ?? outPath;
        i += 1;
      } else if (flag === "--server" && rest[i + 1]) {
        serverName = rest[i + 1] ?? serverName;
        i += 1;
      } else if (flag === "--policy" && rest[i + 1]) {
        policyPath = rest[i + 1];
        i += 1;
      } else if (flag === "--key" && rest[i + 1]) {
        keyPath = rest[i + 1];
        i += 1;
      } else if (flag === "--ephemeral-key") {
        ephemeralKey = true;
      } else if (flag === "--no-sign") {
        sign = false;
      } else if (flag === "--audit") {
        audit = true;
      }
    }

    if (!upstreamUrl) {
      console.error("snarx proxy-http: missing required --upstream <url>");
      process.exit(2);
    }

    let policy: SnarxPolicy = DEFAULT_POLICY;
    if (policyPath) {
      const rawPolicy = await readFile(policyPath, "utf8");
      const parsedPolicy = parsePolicy(rawPolicy);
      if (!parsedPolicy.ok) {
        console.error(`snarx proxy-http: invalid policy "${policyPath}" — ${parsedPolicy.error}`);
        process.exit(2);
      }
      policy = parsedPolicy.policy;
    }
    if (audit) {
      policy = { ...policy, mode: "audit" };
    }

    let keyPair: Awaited<ReturnType<typeof loadOrCreateSigningKey>>["keyPair"] | undefined;
    if (sign && !ephemeralKey) {
      const loaded = await loadOrCreateSigningKey(keyPath ?? defaultSigningKeyPath());
      keyPair = loaded.keyPair;
    }

    const httpOptions: Parameters<typeof startHttpProxy>[0] = {
      upstreamUrl,
      port,
      outPath,
      serverName,
      sign,
      policy,
    };
    if (keyPair !== undefined) {
      httpOptions.keyPair = keyPair;
    }

    const handle = await startHttpProxy(httpOptions);
    process.stderr.write(
      `[snarx] HTTP MCP firewall listening on ${handle.url} -> ${upstreamUrl}\n`,
    );

    const shutdown = async () => {
      await handle.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  console.error(`snarx: unknown command "${command}". Run "snarx --help" for usage.`);
  process.exit(2);
}

void main();
