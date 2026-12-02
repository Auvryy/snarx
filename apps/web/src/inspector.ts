import {
  type BundleSummary,
  type ReplayReport,
  type SecurityFinding,
  type SnarxBundle,
  type SnarxPolicy,
  type VerifyBundleResult,
  parseBundle,
  replayBundle,
  scanBundle,
  summarizeBundle,
  verifyBundle,
} from "@snarx/core";

export type AnalysisResult =
  | {
      ok: true;
      bundle: SnarxBundle;
      integrity: VerifyBundleResult;
      findings: SecurityFinding[];
      summary: BundleSummary;
      replay: ReplayReport;
    }
  | {
      ok: false;
      error: string;
    };

export async function analyzeBundleText(
  rawJson: string,
  policy: SnarxPolicy,
  expectedPublicKeyBase64?: string,
): Promise<AnalysisResult> {
  const parsed = parseBundle(rawJson);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error };
  }

  const trimmedKey = expectedPublicKeyBase64?.trim();
  const verifyOpts =
    trimmedKey && trimmedKey.length > 0 ? { expectedPublicKeyBase64: trimmedKey } : undefined;

  const [integrity, findings, replay] = await Promise.all([
    verifyBundle(parsed.bundle, verifyOpts),
    scanBundle(parsed.bundle, verifyOpts),
    replayBundle(parsed.bundle, policy),
  ]);

  const summary = summarizeBundle(parsed.bundle, findings);

  return {
    ok: true,
    bundle: parsed.bundle,
    integrity,
    findings,
    summary,
    replay,
  };
}

export function parseCommaList(input: string): string[] {
  return input
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function formatPolicyJson(policy: SnarxPolicy): string {
  return `${JSON.stringify(policy, null, 2)}\n`;
}
