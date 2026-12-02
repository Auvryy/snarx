import { readFile } from "node:fs/promises";
import { type SecurityFinding, parseBundle, scanBundle, summarizeBundle } from "@snarx/core";
import { findTrustedKeyByPublicKey } from "./trust.js";

export interface ScanCommandOptions {
  json?: boolean;
  expectedPublicKeyBase64?: string;
  requireTrusted?: boolean;
  trustStorePath?: string;
}

export interface ScanCommandOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export async function executeScan(
  filePath: string,
  options: ScanCommandOptions = {},
): Promise<ScanCommandOutput> {
  let raw: string;
  try {
    raw = await readFile(filePath, "utf8");
  } catch (err) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx scan: failed to read "${filePath}": ${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const parsed = parseBundle(raw);
  if (!parsed.ok) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx scan: invalid .snarx bundle — ${parsed.error}\n`,
    };
  }

  let expectedKey = options.expectedPublicKeyBase64;
  let untrustedReason: string | undefined;

  if (options.requireTrusted && expectedKey === undefined) {
    const sigPub = parsed.bundle.signature?.publicKeyBase64;
    if (!sigPub) {
      untrustedReason = "Bundle is unsigned, but --trusted verification was requested.";
    } else {
      const matched = await findTrustedKeyByPublicKey(sigPub, options.trustStorePath);
      if (!matched) {
        untrustedReason = "Bundle is not signed by any key in the local trust store.";
      } else {
        expectedKey = matched.publicKeyBase64;
      }
    }
  }

  const scanOpts = expectedKey !== undefined ? { expectedPublicKeyBase64: expectedKey } : undefined;
  const findings: SecurityFinding[] = await scanBundle(parsed.bundle, scanOpts);
  if (untrustedReason) {
    findings.unshift({
      ruleId: "SNX-05",
      title: "Untrusted Bundle Signer",
      severity: "critical",
      seq: parsed.bundle.events.length,
      summary: untrustedReason,
      evidence: { requireTrusted: true },
    });
  }
  const summary = summarizeBundle(parsed.bundle, findings);
  const hasHighOrCritical =
    summary.findingsBySeverity.critical > 0 || summary.findingsBySeverity.high > 0;
  const exitCode = hasHighOrCritical ? 1 : 0;

  if (options.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify({ summary, findings }, null, 2)}\n`,
      stderr: "",
    };
  }

  const lines: string[] = [
    `snarx scan — ${filePath}`,
    `Bundle: ${summary.bundleId} | Events: ${summary.eventCount} | Tokens: ${summary.totalTokens} | Redacted: ${summary.redactedCount}`,
    `Findings: ${findings.length} (critical=${summary.findingsBySeverity.critical}, high=${summary.findingsBySeverity.high}, medium=${summary.findingsBySeverity.medium}, low=${summary.findingsBySeverity.low})`,
  ];

  if (findings.length === 0) {
    lines.push("Status: CLEAN — no security findings detected.");
  } else {
    lines.push("");
    for (const f of findings) {
      lines.push(
        `  [${f.severity.toUpperCase()}] ${f.ruleId} (seq #${f.seq}) ${f.title}: ${f.summary}`,
      );
    }
  }

  return {
    exitCode,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
