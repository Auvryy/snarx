import { readFile } from "node:fs/promises";
import {
  DEFAULT_POLICY,
  type SnarxPolicy,
  parseBundle,
  parsePolicy,
  replayBundle,
} from "@snarx/core";

export interface ReplayCommandOptions {
  policyPath?: string;
  json?: boolean;
}

export interface ReplayCommandOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export async function executeReplay(
  filePath: string,
  options: ReplayCommandOptions = {},
): Promise<ReplayCommandOutput> {
  let rawBundle: string;
  try {
    rawBundle = await readFile(filePath, "utf8");
  } catch (err) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx replay: failed to read "${filePath}": ${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const parsedBundle = parseBundle(rawBundle);
  if (!parsedBundle.ok) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx replay: invalid .snarx bundle — ${parsedBundle.error}\n`,
    };
  }

  let policy: SnarxPolicy = DEFAULT_POLICY;
  if (options.policyPath) {
    let rawPolicy: string;
    try {
      rawPolicy = await readFile(options.policyPath, "utf8");
    } catch (err) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `snarx replay: failed to read policy "${options.policyPath}": ${err instanceof Error ? err.message : String(err)}\n`,
      };
    }
    const parsedPolicy = parsePolicy(rawPolicy);
    if (!parsedPolicy.ok) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `snarx replay: invalid policy — ${parsedPolicy.error}\n`,
      };
    }
    policy = parsedPolicy.policy;
  }

  const report = await replayBundle(parsedBundle.bundle, policy);
  const exitCode = report.blockedCount > 0 ? 1 : 0;

  if (options.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: "",
    };
  }

  const lines: string[] = [
    `snarx replay — ${filePath} (mode=${report.policyMode})`,
    `Events: ${report.totalEvents} | Allowed: ${report.allowedCount} | Alerted: ${report.alertedCount} | Stripped: ${report.strippedCount} | Blocked: ${report.blockedCount}`,
  ];

  if (report.decisions.length === 0) {
    lines.push("Status: ALL ALLOWED — no policy actions triggered.");
  } else {
    lines.push("");
    for (const entry of report.decisions) {
      const rule = entry.decision.ruleId ?? "SNX-POLICY";
      const tool = entry.toolName ? ` (${entry.toolName})` : "";
      lines.push(
        `  [${entry.decision.action.toUpperCase()}] ${rule} (seq #${entry.seq}, ${entry.kind}${tool}): ${entry.decision.reason ?? ""}`,
      );
    }
  }

  return {
    exitCode,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
