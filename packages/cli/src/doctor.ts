import { spawnSync } from "node:child_process";
import { access } from "node:fs/promises";
import { SNARX_SCHEMA_VERSION, generateSigningKeyPair } from "@snarx/core";
import { defaultSigningKeyPath } from "./keys.js";
import { resolveSandboxBinary } from "./sandbox.js";
import { defaultTrustStorePath, loadTrustStore } from "./trust.js";

export interface DoctorReport {
  schemaVersion: string;
  node: {
    version: string;
    major: number;
    ok: boolean;
  };
  webCryptoEd25519: {
    ok: boolean;
    error?: string;
  };
  signingKey: {
    path: string;
    exists: boolean;
  };
  trustStore: {
    path: string;
    trustedCount: number;
  };
  sandbox: {
    binaryPath: string | null;
    landlock: boolean;
    unprivilegedUserns: boolean;
    bwrap: boolean;
    ready: boolean;
  };
}

export interface DoctorCommandOptions {
  json?: boolean;
}

export interface DoctorCommandOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export async function executeDoctor(
  options: DoctorCommandOptions = {},
): Promise<DoctorCommandOutput> {
  const version = process.versions.node;
  const major = Number.parseInt(version.split(".")[0] ?? "0", 10);
  const nodeOk = Number.isInteger(major) && major >= 22;

  let webCryptoOk = true;
  let webCryptoErr: string | undefined;
  try {
    await generateSigningKeyPair();
  } catch (err) {
    webCryptoOk = false;
    webCryptoErr = err instanceof Error ? err.message : String(err);
  }

  const signingKeyPath = defaultSigningKeyPath();
  let signingKeyExists = false;
  try {
    await access(signingKeyPath);
    signingKeyExists = true;
  } catch {
    signingKeyExists = false;
  }

  const trustPath = defaultTrustStorePath();
  let trustedCount = 0;
  try {
    const entries = await loadTrustStore(trustPath);
    trustedCount = entries.length;
  } catch {
    trustedCount = 0;
  }

  const sandboxBin = await resolveSandboxBinary();
  let landlock = false;
  let unprivilegedUserns = false;
  let bwrap = false;
  let sandboxReady = false;

  if (sandboxBin) {
    const res = spawnSync(sandboxBin, ["--probe"], { encoding: "utf8" });
    try {
      const parsed = JSON.parse(res.stdout.trim()) as {
        landlock?: boolean;
        unprivileged_userns?: boolean;
        bwrap?: boolean;
      };
      landlock = Boolean(parsed.landlock);
      unprivilegedUserns = Boolean(parsed.unprivileged_userns);
      bwrap = Boolean(parsed.bwrap);
      sandboxReady = res.status === 0 && landlock && unprivilegedUserns && bwrap;
    } catch {
      sandboxReady = false;
    }
  }

  const webCryptoField: DoctorReport["webCryptoEd25519"] = { ok: webCryptoOk };
  if (webCryptoErr !== undefined) {
    webCryptoField.error = webCryptoErr;
  }

  const report: DoctorReport = {
    schemaVersion: SNARX_SCHEMA_VERSION,
    node: { version, major, ok: nodeOk },
    webCryptoEd25519: webCryptoField,
    signingKey: { path: signingKeyPath, exists: signingKeyExists },
    trustStore: { path: trustPath, trustedCount },
    sandbox: {
      binaryPath: sandboxBin,
      landlock,
      unprivilegedUserns,
      bwrap,
      ready: sandboxReady,
    },
  };

  const exitCode = nodeOk && webCryptoOk ? 0 : 1;

  if (options.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: "",
    };
  }

  const lines = [
    `snarx doctor (schema v${report.schemaVersion})`,
    `  Node.js:          v${report.node.version} (${report.node.ok ? "OK" : "FAIL: requires >= 22"})`,
    `  WebCrypto Ed25519:${report.webCryptoEd25519.ok ? " OK" : ` FAIL (${report.webCryptoEd25519.error ?? "unknown"})`}`,
    `  Signing Key:      ${report.signingKey.path} (${report.signingKey.exists ? "present" : "not created yet"})`,
    `  Trust Store:      ${report.trustStore.path} (${report.trustStore.trustedCount} trusted key(s))`,
    `  Linux Sandbox:    ${report.sandbox.ready ? "READY" : "NOT READY"} (bin=${report.sandbox.binaryPath ?? "missing"}, landlock=${report.sandbox.landlock}, userns=${report.sandbox.unprivilegedUserns}, bwrap=${report.sandbox.bwrap})`,
  ];

  return {
    exitCode,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
