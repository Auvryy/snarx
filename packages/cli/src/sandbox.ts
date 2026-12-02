import { constants } from "node:fs";
import { access } from "node:fs/promises";
import { delimiter, join, resolve } from "node:path";

export type SandboxProfile = "strict" | "workspace" | "readonly";

export interface SandboxConfig {
  profile: SandboxProfile;
  workspace: string;
  allowNet: boolean;
  binaryPath?: string;
}

async function isExecutable(filePath: string): Promise<boolean> {
  try {
    await access(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export async function resolveSandboxBinary(explicitPath?: string): Promise<string | null> {
  const override = explicitPath?.trim() || process.env.SNARX_SANDBOX_BIN?.trim();
  if (override) {
    return (await isExecutable(override)) ? override : null;
  }

  const repoRoot = resolve(import.meta.dirname, "../../..");
  const candidates = [
    join(repoRoot, "packages/sandbox-rs/target/release/snarx-sandbox"),
    join(repoRoot, "packages/sandbox-rs/target/debug/snarx-sandbox"),
  ];

  const pathVar = process.env.PATH ?? "";
  for (const dir of pathVar.split(delimiter)) {
    if (dir) {
      candidates.push(join(dir, "snarx-sandbox"));
    }
  }

  for (const candidate of candidates) {
    if (await isExecutable(candidate)) {
      return candidate;
    }
  }

  return null;
}

export function buildSandboxArgs(config: SandboxConfig, command: string, args: string[]): string[] {
  const out = ["--profile", config.profile, "--workspace", config.workspace];
  if (config.allowNet) {
    out.push("--allow-net");
  }
  out.push("--", command, ...args);
  return out;
}
