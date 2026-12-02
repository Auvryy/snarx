import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export interface TrustStoreEntry {
  name: string;
  publicKeyBase64: string;
  addedAt: string;
}

export function defaultTrustStorePath(): string {
  const override = process.env.SNARX_TRUST_PATH?.trim();
  if (override) {
    return override;
  }
  return join(homedir(), ".config", "snarx", "trusted-keys.json");
}

export async function loadTrustStore(
  storePath: string = defaultTrustStorePath(),
): Promise<TrustStoreEntry[]> {
  try {
    const raw = await readFile(storePath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (item): item is TrustStoreEntry =>
        item !== null &&
        typeof item === "object" &&
        typeof (item as Record<string, unknown>).name === "string" &&
        typeof (item as Record<string, unknown>).publicKeyBase64 === "string" &&
        typeof (item as Record<string, unknown>).addedAt === "string",
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return [];
    }
    throw err;
  }
}

async function saveTrustStore(
  entries: readonly TrustStoreEntry[],
  storePath: string,
): Promise<void> {
  await mkdir(dirname(storePath), { recursive: true, mode: 0o700 });
  await writeFile(storePath, `${JSON.stringify(entries, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  await chmod(storePath, 0o600);
}

export async function addTrustedKey(
  name: string,
  publicKeyBase64: string,
  storePath: string = defaultTrustStorePath(),
): Promise<TrustStoreEntry> {
  const trimmedName = name.trim();
  const trimmedKey = publicKeyBase64.trim();
  if (!trimmedName) {
    throw new Error("Trusted key name cannot be empty");
  }
  if (!trimmedKey || Buffer.from(trimmedKey, "base64").length !== 32) {
    throw new Error("Expected a valid 32-byte raw Ed25519 public key in base64");
  }

  const entries = await loadTrustStore(storePath);
  const entry: TrustStoreEntry = {
    name: trimmedName,
    publicKeyBase64: trimmedKey,
    addedAt: new Date().toISOString(),
  };

  const filtered = entries.filter((e) => e.name !== trimmedName);
  filtered.push(entry);
  await saveTrustStore(filtered, storePath);
  return entry;
}

export async function removeTrustedKey(
  name: string,
  storePath: string = defaultTrustStorePath(),
): Promise<boolean> {
  const entries = await loadTrustStore(storePath);
  const next = entries.filter((e) => e.name !== name.trim());
  if (next.length === entries.length) {
    return false;
  }
  await saveTrustStore(next, storePath);
  return true;
}

export async function findTrustedKeyByPublicKey(
  publicKeyBase64: string,
  storePath: string = defaultTrustStorePath(),
): Promise<TrustStoreEntry | undefined> {
  const entries = await loadTrustStore(storePath);
  return entries.find((e) => e.publicKeyBase64 === publicKeyBase64);
}
