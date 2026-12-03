import { readFile, writeFile } from "node:fs/promises";
import { type generateSigningKeyPair, parseClaudeCodeTranscript, sealBundle } from "@snarx/core";
import { defaultSigningKeyPath, loadOrCreateSigningKey } from "./keys.js";

export type ImportSource = "claude-code";

export interface ImportCommandOptions {
  source?: ImportSource;
  outPath?: string;
  sign?: boolean;
  keyPath?: string;
  ephemeralKey?: boolean;
  keyPair?: Awaited<ReturnType<typeof generateSigningKeyPair>>;
}

export interface ImportCommandOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export async function executeImport(
  inputPath: string,
  options: ImportCommandOptions = {},
): Promise<ImportCommandOutput> {
  const source = options.source ?? "claude-code";
  if (source !== "claude-code") {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx import: unsupported --source "${String(source)}" (supported: claude-code)\n`,
    };
  }

  let rawText: string;
  try {
    rawText = await readFile(inputPath, "utf8");
  } catch (err) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `snarx import: failed to read "${inputPath}": ${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const parsed = parseClaudeCodeTranscript(rawText);
  const sign = options.sign ?? true;

  let keyPair = options.keyPair;
  if (sign && !keyPair && !options.ephemeralKey) {
    const loaded = await loadOrCreateSigningKey(options.keyPath ?? defaultSigningKeyPath());
    keyPair = loaded.keyPair;
  } else if (sign && !keyPair && options.ephemeralKey) {
    const { generateSigningKeyPair: genKey } = await import("@snarx/core");
    keyPair = await genKey();
  }

  const bundle = await sealBundle(parsed.events, keyPair ? { keyPair } : {});
  const outPath = options.outPath ?? `${inputPath}.snarx`;
  await writeFile(outPath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");

  return {
    exitCode: 0,
    stdout: `Imported ${bundle.events.length} event(s) (skipped=${parsed.skippedLines}, redacted=${bundle.redactedCount}, signed=${Boolean(bundle.signature)}) -> ${outPath}\n`,
    stderr: "",
  };
}
