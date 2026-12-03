import { canonicalJson, sha256Hex } from "./crypto.js";
import { findInvisibleUnicode, findSensitivePaths } from "./detectors.js";
import type { SnarxBundle, SnarxEventInput } from "./schema.js";

export const SNARX_POLICY_VERSION = "0.1.0" as const;

export type PolicyMode = "enforce" | "audit";
export type RugPullAction = "block" | "alert" | "allow";
export type HiddenUnicodeAction = "block" | "strip" | "alert" | "allow";
export type SensitivePathAction = "block" | "alert" | "allow";
export type PolicyAction = "allow" | "alert" | "strip" | "block";

const ACTION_RANK: Record<PolicyAction, number> = {
  allow: 0,
  alert: 1,
  strip: 2,
  block: 3,
};

function pickStricter(current: PolicyDecision, candidate: PolicyDecision): PolicyDecision {
  const currRank = ACTION_RANK[current.action];
  const nextRank = ACTION_RANK[candidate.action];
  if (nextRank > currRank) {
    return candidate;
  }
  if (nextRank === currRank && candidate.wouldBlock && !current.wouldBlock) {
    return candidate;
  }
  return current;
}

export interface SnarxPolicy {
  policyVersion: typeof SNARX_POLICY_VERSION;
  mode: PolicyMode;
  onRugPull: RugPullAction;
  onHiddenUnicode: HiddenUnicodeAction;
  onSensitivePath: SensitivePathAction;
  denyTools: string[];
  denyPathPatterns: string[];
  maxConsecutiveErrors: number;
}

export const DEFAULT_POLICY: SnarxPolicy = {
  policyVersion: SNARX_POLICY_VERSION,
  mode: "enforce",
  onRugPull: "block",
  onHiddenUnicode: "strip",
  onSensitivePath: "block",
  denyTools: [],
  denyPathPatterns: [],
  maxConsecutiveErrors: 3,
};

export type ParsePolicyResult = { ok: true; policy: SnarxPolicy } | { ok: false; error: string };

function isStringArray(val: unknown): val is string[] {
  return Array.isArray(val) && val.every((item) => typeof item === "string");
}

export function parsePolicy(jsonText: string): ParsePolicyResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    return {
      ok: false,
      error: `Invalid policy JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "Policy root must be a JSON object" };
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.policyVersion !== undefined && obj.policyVersion !== SNARX_POLICY_VERSION) {
    return {
      ok: false,
      error: `Unsupported policyVersion "${String(obj.policyVersion)}" (expected "${SNARX_POLICY_VERSION}")`,
    };
  }

  const mode = obj.mode ?? DEFAULT_POLICY.mode;
  if (mode !== "enforce" && mode !== "audit") {
    return { ok: false, error: `Invalid policy mode "${String(mode)}"` };
  }

  const onRugPull = obj.onRugPull ?? DEFAULT_POLICY.onRugPull;
  if (onRugPull !== "block" && onRugPull !== "alert" && onRugPull !== "allow") {
    return { ok: false, error: `Invalid onRugPull "${String(onRugPull)}"` };
  }

  const onHiddenUnicode = obj.onHiddenUnicode ?? DEFAULT_POLICY.onHiddenUnicode;
  if (
    onHiddenUnicode !== "block" &&
    onHiddenUnicode !== "strip" &&
    onHiddenUnicode !== "alert" &&
    onHiddenUnicode !== "allow"
  ) {
    return { ok: false, error: `Invalid onHiddenUnicode "${String(onHiddenUnicode)}"` };
  }

  const onSensitivePath = obj.onSensitivePath ?? DEFAULT_POLICY.onSensitivePath;
  if (onSensitivePath !== "block" && onSensitivePath !== "alert" && onSensitivePath !== "allow") {
    return { ok: false, error: `Invalid onSensitivePath "${String(onSensitivePath)}"` };
  }

  const denyTools = obj.denyTools ?? DEFAULT_POLICY.denyTools;
  if (!isStringArray(denyTools)) {
    return { ok: false, error: "denyTools must be an array of strings" };
  }

  const denyPathPatterns = obj.denyPathPatterns ?? DEFAULT_POLICY.denyPathPatterns;
  if (!isStringArray(denyPathPatterns)) {
    return { ok: false, error: "denyPathPatterns must be an array of strings" };
  }

  const maxConsecutiveErrors = obj.maxConsecutiveErrors ?? DEFAULT_POLICY.maxConsecutiveErrors;
  if (
    typeof maxConsecutiveErrors !== "number" ||
    !Number.isInteger(maxConsecutiveErrors) ||
    maxConsecutiveErrors < 1
  ) {
    return { ok: false, error: "maxConsecutiveErrors must be a positive integer" };
  }

  return {
    ok: true,
    policy: {
      policyVersion: SNARX_POLICY_VERSION,
      mode,
      onRugPull,
      onHiddenUnicode,
      onSensitivePath,
      denyTools: [...denyTools],
      denyPathPatterns: [...denyPathPatterns],
      maxConsecutiveErrors,
    },
  };
}

export interface PolicyDecision {
  action: PolicyAction;
  wouldBlock: boolean;
  ruleId?: "SNX-01" | "SNX-02" | "SNX-03" | "SNX-04" | "SNX-POLICY";
  reason?: string;
  evidence?: Record<string, unknown>;
}

export class PolicyEvaluator {
  private readonly policy: SnarxPolicy;
  private readonly pinnedToolHashes = new Map<string, string>();
  private readonly deniedTools: Set<string>;
  private readonly denyPathSubstrings: string[];
  private streakKey: string | null = null;
  private streakCount = 0;

  constructor(policy: SnarxPolicy = DEFAULT_POLICY) {
    this.policy = policy;
    this.deniedTools = new Set(policy.denyTools);
    this.denyPathSubstrings = policy.denyPathPatterns
      .map((p) => p.trim().toLowerCase())
      .filter((p) => p.length > 0);
  }

  private resolveAction(
    configured: PolicyAction,
    ruleId: NonNullable<PolicyDecision["ruleId"]>,
    reason: string,
    evidence?: Record<string, unknown>,
  ): PolicyDecision {
    if (configured === "allow") {
      return { action: "allow", wouldBlock: false };
    }
    const wouldBlock = configured === "block" || configured === "strip";
    const action: PolicyAction = this.policy.mode === "audit" && wouldBlock ? "alert" : configured;
    const decision: PolicyDecision = {
      action,
      wouldBlock,
      ruleId,
      reason,
    };
    if (evidence !== undefined) {
      decision.evidence = evidence;
    }
    return decision;
  }

  async evaluateEvent(event: SnarxEventInput): Promise<PolicyDecision> {
    let best: PolicyDecision = { action: "allow", wouldBlock: false };

    if (event.kind === "tool_call" && event.toolName && this.deniedTools.has(event.toolName)) {
      best = pickStricter(
        best,
        this.resolveAction(
          "block",
          "SNX-POLICY",
          `Tool "${event.toolName}" is explicitly denied by policy.`,
          { toolName: event.toolName },
        ),
      );
    }

    const serialized = JSON.stringify(event.payload);

    if (event.kind === "tool_call") {
      if (this.policy.onSensitivePath !== "allow") {
        const matchedPaths = findSensitivePaths(serialized);
        if (matchedPaths.length > 0) {
          best = pickStricter(
            best,
            this.resolveAction(
              this.policy.onSensitivePath,
              "SNX-03",
              `Tool call "${event.toolName ?? "unknown"}" targeted a restricted path (${matchedPaths.join(", ")}).`,
              { matchedPaths },
            ),
          );
        }
      }

      if (this.denyPathSubstrings.length > 0) {
        const lowerPayload = serialized.toLowerCase();
        const customMatched = this.denyPathSubstrings.filter((sub) => lowerPayload.includes(sub));
        if (customMatched.length > 0) {
          best = pickStricter(
            best,
            this.resolveAction(
              "block",
              "SNX-POLICY",
              `Tool call "${event.toolName ?? "unknown"}" matched denied path pattern (${customMatched.join(", ")}).`,
              { matchedPaths: customMatched },
            ),
          );
        }
      }
    }

    if (event.kind === "tool_list" && Array.isArray(event.payload.tools)) {
      const server = event.serverName ?? "default";
      const mutatedTools: string[] = [];

      for (const tool of event.payload.tools) {
        if (tool && typeof tool === "object" && "name" in tool && typeof tool.name === "string") {
          const key = `${server}::${tool.name}`;
          const hash = await sha256Hex(canonicalJson(tool));
          const previous = this.pinnedToolHashes.get(key);
          if (previous && previous !== hash) {
            mutatedTools.push(tool.name);
          } else if (!previous) {
            this.pinnedToolHashes.set(key, hash);
          }
        }
      }

      if (mutatedTools.length > 0 && this.policy.onRugPull !== "allow") {
        best = pickStricter(
          best,
          this.resolveAction(
            this.policy.onRugPull,
            "SNX-02",
            `Tool schema/description mutated mid-session on server "${server}": ${mutatedTools.join(", ")}.`,
            { server, mutatedTools },
          ),
        );
      }
    }

    if (this.policy.onHiddenUnicode !== "allow") {
      const hidden = findInvisibleUnicode(serialized);
      if (hidden.count > 0) {
        best = pickStricter(
          best,
          this.resolveAction(
            this.policy.onHiddenUnicode,
            "SNX-01",
            `Detected ${hidden.count} invisible Unicode character(s) (${hidden.codePoints.join(", ")}).`,
            { count: hidden.count, codePoints: hidden.codePoints },
          ),
        );
      }
    }

    if (event.kind === "tool_result" && event.isError) {
      const key = `${event.toolName ?? "unknown"}::${serialized}`;
      if (key === this.streakKey) {
        this.streakCount += 1;
      } else {
        this.streakKey = key;
        this.streakCount = 1;
      }
      if (this.streakCount >= this.policy.maxConsecutiveErrors) {
        best = pickStricter(
          best,
          this.resolveAction(
            "alert",
            "SNX-04",
            `Tool "${event.toolName ?? "unknown"}" failed identically ${this.streakCount} consecutive times.`,
            { toolName: event.toolName ?? "unknown", repeatCount: this.streakCount },
          ),
        );
      }
    } else if (event.kind === "tool_result") {
      this.streakKey = null;
      this.streakCount = 0;
    }

    return best;
  }
}

export interface ReplayDecisionEntry {
  seq: number;
  kind: SnarxEventInput["kind"];
  toolName?: string;
  decision: PolicyDecision;
}

export interface ReplayReport {
  bundleId: string;
  policyMode: PolicyMode;
  totalEvents: number;
  allowedCount: number;
  alertedCount: number;
  strippedCount: number;
  blockedCount: number;
  decisions: ReplayDecisionEntry[];
}

export async function replayBundle(
  bundle: SnarxBundle,
  policy: SnarxPolicy = DEFAULT_POLICY,
): Promise<ReplayReport> {
  const evaluator = new PolicyEvaluator(policy);
  let allowedCount = 0;
  let alertedCount = 0;
  let strippedCount = 0;
  let blockedCount = 0;
  const decisions: ReplayDecisionEntry[] = [];

  for (const ev of bundle.events) {
    const decision = await evaluator.evaluateEvent(ev);
    if (decision.action === "allow") {
      allowedCount += 1;
    } else {
      if (decision.action === "alert") alertedCount += 1;
      if (decision.action === "strip") strippedCount += 1;
      if (decision.action === "block") blockedCount += 1;
      const entry: ReplayDecisionEntry = {
        seq: ev.seq,
        kind: ev.kind,
        decision,
      };
      if (ev.toolName !== undefined) {
        entry.toolName = ev.toolName;
      }
      decisions.push(entry);
    }
  }

  return {
    bundleId: bundle.bundleId,
    policyMode: policy.mode,
    totalEvents: bundle.events.length,
    allowedCount,
    alertedCount,
    strippedCount,
    blockedCount,
    decisions,
  };
}
