import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  type SerializedSigningKeyPairJwk,
  exportPublicKeyBase64,
  exportSigningKeyPairJwk,
  generateSigningKeyPair,
  importSigningKeyPairJwk,
} from "@snarx/core";

export interface LoadedSigningKey {
  keyPair: Awaited<ReturnType<typeof generateSigningKeyPair>>;
  publicKeyBase64: string;
  keyPath: string;
  created: boolean;
}

export function defaultSigningKeyPath(): string {
  const override = process.env.SNARX_KEY_PATH?.trim();
  if (override) {
    return override;
  }
  return join(homedir(), ".config", "snarx", "signing-key.jwk.json");
}

export async function loadOrCreateSigningKey(
  keyPath: string = defaultSigningKeyPath(),
): Promise<LoadedSigningKey> {
  try {
    const raw = await readFile(keyPath, "utf8");
    const parsed = JSON.parse(raw) as SerializedSigningKeyPairJwk;
    const keyPair = await importSigningKeyPairJwk(parsed);
    const publicKeyBase64 = await exportPublicKeyBase64(keyPair.publicKey);
    return { keyPair, publicKeyBase64, keyPath, created: false };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      throw err;
    }
  }

  const keyPair = await generateSigningKeyPair();
  const jwk = await exportSigningKeyPairJwk(keyPair);
  const publicKeyBase64 = await exportPublicKeyBase64(keyPair.publicKey);

  await mkdir(dirname(keyPath), { recursive: true, mode: 0o700 });
  await writeFile(keyPath, `${JSON.stringify(jwk, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  await chmod(keyPath, 0o600);

  return { keyPair, publicKeyBase64, keyPath, created: true };
}
