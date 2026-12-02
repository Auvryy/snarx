import { DEFAULT_POLICY, exportPublicKeyBase64, generateSigningKeyPair } from "@snarx/core";
import { describe, expect, it } from "vitest";
import { DEMO_FIXTURES } from "./fixtures.js";
import { analyzeBundleText, formatPolicyJson, parseCommaList } from "./inspector.js";

describe("web inspector offline bundle analysis", () => {
  it("analyzes mcp-rug-pull fixture under enforce and audit policies", async () => {
    const rugPull = DEMO_FIXTURES.find((f) => f.id === "mcp-rug-pull");
    expect(rugPull).toBeDefined();
    if (!rugPull) return;

    const enforced = await analyzeBundleText(rugPull.rawJson, DEFAULT_POLICY);
    expect(enforced.ok).toBe(true);
    if (!enforced.ok) return;

    expect(enforced.integrity.valid).toBe(true);
    expect(enforced.findings.some((f) => f.ruleId === "SNX-02")).toBe(true);
    expect(enforced.replay.blockedCount).toBe(2);

    const audited = await analyzeBundleText(rugPull.rawJson, {
      ...DEFAULT_POLICY,
      mode: "audit",
    });
    expect(audited.ok).toBe(true);
    if (!audited.ok) return;

    expect(audited.replay.blockedCount).toBe(0);
    expect(audited.replay.alertedCount).toBe(2);
  });

  it("analyzes hidden-unicode-hijack fixture and detects SNX-01 + SNX-03", async () => {
    const hijack = DEMO_FIXTURES.find((f) => f.id === "hidden-unicode-hijack");
    expect(hijack).toBeDefined();
    if (!hijack) return;

    const res = await analyzeBundleText(hijack.rawJson, DEFAULT_POLICY);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.findings.some((f) => f.ruleId === "SNX-01")).toBe(true);
    expect(res.findings.some((f) => f.ruleId === "SNX-03")).toBe(true);
    expect(res.replay.strippedCount).toBeGreaterThanOrEqual(1);
    expect(res.replay.blockedCount).toBeGreaterThanOrEqual(1);
  });

  it("verifies matching trusted public key and rejects mismatched public key", async () => {
    const rugPull = DEMO_FIXTURES[0];
    expect(rugPull).toBeDefined();
    if (!rugPull) return;

    const baseline = await analyzeBundleText(rugPull.rawJson, DEFAULT_POLICY);
    expect(baseline.ok).toBe(true);
    if (!baseline.ok) return;

    const bundlePubKey = baseline.bundle.signature?.publicKeyBase64;
    expect(bundlePubKey).toBeTruthy();

    const matched = await analyzeBundleText(rugPull.rawJson, DEFAULT_POLICY, bundlePubKey);
    expect(matched.ok).toBe(true);
    if (matched.ok) {
      expect(matched.integrity.valid).toBe(true);
      expect(matched.integrity.signatureValid).toBe(true);
    }

    const otherKey = await generateSigningKeyPair();
    const wrongPub = await exportPublicKeyBase64(otherKey.publicKey);
    const mismatched = await analyzeBundleText(rugPull.rawJson, DEFAULT_POLICY, wrongPub);
    expect(mismatched.ok).toBe(true);
    if (mismatched.ok) {
      expect(mismatched.integrity.valid).toBe(false);
      expect(mismatched.findings.some((f) => f.ruleId === "SNX-05")).toBe(true);
    }
  });

  it("returns structured error on invalid JSON and formats policy lists cleanly", async () => {
    const bad = await analyzeBundleText("{not-json", DEFAULT_POLICY);
    expect(bad.ok).toBe(false);
    expect(parseCommaList(" bash , , read_file ")).toEqual(["bash", "read_file"]);
    expect(JSON.parse(formatPolicyJson(DEFAULT_POLICY)).mode).toBe("enforce");
  });
});
