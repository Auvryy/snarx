import { spawn } from "node:child_process";
import { appendFile, unlink, writeFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import {
  DEFAULT_POLICY,
  type PolicyDecision,
  PolicyEvaluator,
  type SnarxEventInput,
  type SnarxPolicy,
  generateSigningKeyPair,
  redactUnknown,
  sealBundle,
  stripInvisibleUnicodeUnknown,
} from "@snarx/core";
import { type SandboxConfig, buildSandboxArgs, resolveSandboxBinary } from "./sandbox.js";

export interface ProxyOptions {
  command: string;
  args: string[];
  outPath: string;
  serverName: string;
  sign: boolean;
  policy?: SnarxPolicy;
  keyPair?: Awaited<ReturnType<typeof generateSigningKeyPair>>;
  sandbox?: SandboxConfig;
}

interface PendingRequest {
  method: string;
  toolName?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function makeJsonRpcError(id: unknown, ruleId: string, reason: string): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32001,
      message: `[snarx] Blocked by policy (${ruleId}): ${reason}`,
    },
  };
}

/**
 * Transparently wraps a stdio MCP server with inspect-before-forward policy enforcement,
 * JSON-RPC batch inspection, JSON-decoded hidden Unicode stripping/blocking, live rug-pull
 * and sensitive-path blocking, and sealing of a redacted, hash-chained .snarx bundle on exit.
 */
export async function runProxy(options: ProxyOptions): Promise<number> {
  let spawnCmd = options.command;
  let spawnArgs = options.args;

  if (options.sandbox) {
    const sandboxBin = await resolveSandboxBinary(options.sandbox.binaryPath);
    if (!sandboxBin) {
      process.stderr.write(
        "snarx proxy: FAIL-CLOSED — --sandbox requested, but `snarx-sandbox` binary was not found.\n" +
          "Build it with `pnpm build:sandbox` (or set SNARX_SANDBOX_BIN).\n",
      );
      return 2;
    }
    spawnCmd = sandboxBin;
    spawnArgs = buildSandboxArgs(options.sandbox, options.command, options.args);
  }

  const child = spawn(spawnCmd, spawnArgs, {
    stdio: ["pipe", "pipe", "inherit"],
  });

  const policy = options.policy ?? DEFAULT_POLICY;
  const evaluator = new PolicyEvaluator(policy);
  const events: SnarxEventInput[] = [];
  const pending = new Map<string, PendingRequest>();
  const journalPath = `${options.outPath}.journal.ndjson`;
  let journalQueue = Promise.resolve();
  let flushed = false;

  const pushEvent = (event: SnarxEventInput) => {
    events.push(event);
    const redactedPayload = redactUnknown(event.payload).value as Record<string, unknown>;
    const journalEntry = `${JSON.stringify({ ...event, payload: redactedPayload })}\n`;
    journalQueue = journalQueue
      .then(() => appendFile(journalPath, journalEntry, "utf8"))
      .catch(() => {
        // Best-effort crash-safe journaling must not crash the live proxy pipe.
      });
  };

  const recordHookDecision = (
    decision: PolicyDecision,
    direction: "client_to_server" | "server_to_client",
    toolName?: string,
  ) => {
    const hookEvent: SnarxEventInput = {
      timestamp: new Date().toISOString(),
      source: "mcp-proxy",
      serverName: options.serverName,
      kind: "hook_decision",
      payload: {
        direction,
        action: decision.action,
        wouldBlock: decision.wouldBlock,
        ruleId: decision.ruleId,
        reason: decision.reason,
        evidence: decision.evidence,
      },
    };
    if (toolName !== undefined) {
      hookEvent.toolName = toolName;
    }
    pushEvent(hookEvent);
  };

  const inspectClientFrame = async (
    item: unknown,
  ): Promise<{ forward: unknown | null; error?: Record<string, unknown> }> => {
    if (!isRecord(item) || typeof item.method !== "string") {
      return { forward: item };
    }

    const method = item.method;
    const idKey = item.id !== undefined ? String(item.id) : undefined;
    const params = isRecord(item.params) ? item.params : {};

    let event: SnarxEventInput | null = null;
    let toolName: string | undefined;

    if (method === "tools/call") {
      toolName = typeof params.name === "string" ? params.name : "unknown";
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "tool_call",
        toolName,
        payload: params,
      };
    } else if (method === "resources/read" || method === "prompts/get") {
      toolName = method;
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "tool_call",
        toolName,
        payload: params,
      };
    } else if (
      method === "tools/list" ||
      method === "resources/list" ||
      method === "prompts/list"
    ) {
      if (idKey) pending.set(idKey, { method });
    }

    let forwardItem: Record<string, unknown> = item;

    if (event) {
      pushEvent(event);
      const decision = await evaluator.evaluateEvent(event);

      if (decision.action === "block") {
        const ruleId = decision.ruleId ?? "SNX-POLICY";
        const reason = decision.reason ?? "Blocked by policy";
        process.stderr.write(`[snarx BLOCK] ${ruleId}: ${reason}\n`);
        recordHookDecision(decision, "client_to_server", toolName);
        if (item.id !== undefined) {
          return { forward: null, error: makeJsonRpcError(item.id, ruleId, reason) };
        }
        return { forward: null };
      }

      if (decision.action === "strip") {
        const stripped = stripInvisibleUnicodeUnknown(item.params);
        if (stripped.removedCount > 0) {
          forwardItem = { ...item, params: stripped.value };
          process.stderr.write(
            `[snarx STRIP] ${decision.ruleId ?? "SNX-01"}: stripped ${stripped.removedCount} invisible Unicode character(s) from client request.\n`,
          );
          recordHookDecision(decision, "client_to_server", toolName);
        }
      } else if (decision.action === "alert") {
        process.stderr.write(
          `[snarx ALERT] ${decision.ruleId ?? "SNX-POLICY"}: ${decision.reason ?? ""}\n`,
        );
        recordHookDecision(decision, "client_to_server", toolName);
      }
    }

    if (
      (method === "tools/call" || method === "resources/read" || method === "prompts/get") &&
      idKey
    ) {
      const pendingReq: PendingRequest = { method };
      if (toolName !== undefined) {
        pendingReq.toolName = toolName;
      }
      pending.set(idKey, pendingReq);
    }

    return { forward: forwardItem };
  };

  const handleClientLine = async (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(`${line}\n`);
      }
      return;
    }

    let msg: unknown;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(`${line}\n`);
      }
      return;
    }

    if (Array.isArray(msg)) {
      const forwarded: unknown[] = [];
      const errors: Record<string, unknown>[] = [];
      for (const entry of msg) {
        const res = await inspectClientFrame(entry);
        if (res.forward !== null) {
          forwarded.push(res.forward);
        }
        if (res.error !== undefined) {
          errors.push(res.error);
        }
      }
      if (errors.length > 0) {
        process.stdout.write(`${JSON.stringify(errors)}\n`);
      }
      if (forwarded.length > 0 && child.stdin && !child.stdin.destroyed) {
        child.stdin.write(`${JSON.stringify(forwarded)}\n`);
      }
      return;
    }

    const res = await inspectClientFrame(msg);
    if (res.error !== undefined) {
      process.stdout.write(`${JSON.stringify(res.error)}\n`);
      return;
    }
    if (res.forward !== null && child.stdin && !child.stdin.destroyed) {
      const out = res.forward === msg ? line : JSON.stringify(res.forward);
      child.stdin.write(`${out}\n`);
    }
  };

  const inspectServerFrame = async (
    item: unknown,
  ): Promise<{ out: unknown | null; modified: boolean }> => {
    if (!isRecord(item)) {
      return { out: item, modified: false };
    }

    // Handle server-initiated notifications (e.g., notifications/tools/list_changed)
    if (item.id === undefined && typeof item.method === "string") {
      if (item.method === "notifications/tools/list_changed") {
        const params = isRecord(item.params) ? item.params : {};
        const notifEvent: SnarxEventInput = {
          timestamp: new Date().toISOString(),
          source: "mcp-proxy",
          serverName: options.serverName,
          kind: "message",
          payload: { method: item.method, ...params },
        };
        pushEvent(notifEvent);
        const decision = await evaluator.evaluateEvent(notifEvent);
        if (decision.action === "block") {
          process.stderr.write(
            `[snarx BLOCK] ${decision.ruleId ?? "SNX-01"}: ${decision.reason ?? "Blocked notification"}\n`,
          );
          recordHookDecision(decision, "server_to_client");
          return { out: null, modified: true };
        }
        if (decision.action === "strip" && item.params !== undefined) {
          const stripped = stripInvisibleUnicodeUnknown(item.params);
          if (stripped.removedCount > 0) {
            process.stderr.write(
              `[snarx STRIP] SNX-01: stripped ${stripped.removedCount} invisible Unicode character(s) from notification.\n`,
            );
            recordHookDecision(decision, "server_to_client");
            return { out: { ...item, params: stripped.value }, modified: true };
          }
        }
        process.stderr.write(
          `[snarx ALERT] Server "${options.serverName}" emitted notifications/tools/list_changed.\n`,
        );
      }
      return { out: item, modified: false };
    }

    if (item.id === undefined) {
      return { out: item, modified: false };
    }

    const req = pending.get(String(item.id));
    if (!req) {
      return { out: item, modified: false };
    }
    pending.delete(String(item.id));

    const isError = isRecord(item.error);
    const payload = isError
      ? (item.error as Record<string, unknown>)
      : isRecord(item.result)
        ? item.result
        : { value: item.result };

    let event: SnarxEventInput | null = null;
    if (req.method === "tools/list" && !isError && Array.isArray(payload.tools)) {
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "tool_list",
        payload,
      };
    } else if (req.method === "resources/list" || req.method === "prompts/list") {
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "message",
        toolName: req.method,
        payload,
      };
    } else if (
      req.method === "tools/call" ||
      req.method === "resources/read" ||
      req.method === "prompts/get"
    ) {
      const resultIsError = isError || payload.isError === true;
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "tool_result",
        isError: resultIsError,
        payload,
      };
      if (req.toolName !== undefined) {
        event.toolName = req.toolName;
      }
    }

    if (!event) {
      return { out: item, modified: false };
    }

    pushEvent(event);
    const decision = await evaluator.evaluateEvent(event);

    if (decision.action === "block") {
      const ruleId = decision.ruleId ?? "SNX-02";
      const reason = decision.reason ?? "Blocked by policy";
      process.stderr.write(`[snarx BLOCK] ${ruleId}: ${reason}\n`);
      recordHookDecision(decision, "server_to_client", req.toolName);
      return { out: makeJsonRpcError(item.id, ruleId, reason), modified: true };
    }

    if (decision.action === "strip") {
      const target = isError ? item.error : item.result;
      const stripped = stripInvisibleUnicodeUnknown(target);
      if (stripped.removedCount > 0) {
        const nextItem = isError
          ? { ...item, error: stripped.value }
          : { ...item, result: stripped.value };
        process.stderr.write(
          `[snarx STRIP] ${decision.ruleId ?? "SNX-01"}: stripped ${stripped.removedCount} invisible Unicode character(s) from "${options.serverName}" response.\n`,
        );
        recordHookDecision(decision, "server_to_client", req.toolName);
        return { out: nextItem, modified: true };
      }
    } else if (decision.action === "alert") {
      process.stderr.write(
        `[snarx ALERT] ${decision.ruleId ?? "SNX-POLICY"}: ${decision.reason ?? ""}\n`,
      );
      recordHookDecision(decision, "server_to_client", req.toolName);
    }

    return { out: item, modified: false };
  };

  const handleServerLine = async (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) {
      process.stdout.write(`${line}\n`);
      return;
    }

    let msg: unknown;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${line}\n`);
      return;
    }

    if (Array.isArray(msg)) {
      const outBatch: unknown[] = [];
      for (const entry of msg) {
        const res = await inspectServerFrame(entry);
        if (res.out !== null) {
          outBatch.push(res.out);
        }
      }
      if (outBatch.length > 0) {
        process.stdout.write(`${JSON.stringify(outBatch)}\n`);
      }
      return;
    }

    const res = await inspectServerFrame(msg);
    if (res.out === null) {
      return;
    }
    const text = res.modified ? JSON.stringify(res.out) : line;
    process.stdout.write(`${text}\n`);
  };

  let clientQueue = Promise.resolve();
  let clientClosed = false;
  const clientRl = createInterface({ input: process.stdin, crlfDelay: Number.POSITIVE_INFINITY });
  clientRl.on("line", (line) => {
    clientQueue = clientQueue.then(() => handleClientLine(line));
  });
  clientRl.on("close", () => {
    clientClosed = true;
    clientQueue = clientQueue.then(() => {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.end();
      }
    });
  });

  let serverQueue = Promise.resolve();
  if (child.stdout) {
    const serverRl = createInterface({ input: child.stdout, crlfDelay: Number.POSITIVE_INFINITY });
    serverRl.on("line", (line) => {
      serverQueue = serverQueue.then(() => handleServerLine(line));
    });
  }

  const flushBundle = async () => {
    if (flushed) return;
    flushed = true;
    await Promise.allSettled([clientQueue, serverQueue, journalQueue]);
    const keyPair = options.sign
      ? (options.keyPair ?? (await generateSigningKeyPair()))
      : undefined;
    const bundle = await sealBundle(events, keyPair ? { keyPair } : {});
    await writeFile(options.outPath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");
    await unlink(journalPath).catch(() => {});
    process.stderr.write(
      `[snarx] Sealed ${bundle.events.length} event(s) (redacted=${bundle.redactedCount}, signed=${Boolean(bundle.signature)}) -> ${options.outPath}\n`,
    );
  };

  const forwardSignal = (sig: NodeJS.Signals) => {
    if (!child.killed) {
      child.kill(sig);
    }
  };
  process.on("SIGINT", forwardSignal);
  process.on("SIGTERM", forwardSignal);

  const exitCode = await new Promise<number>((resolve) => {
    child.on("error", (err) => {
      process.stderr.write(`snarx proxy: failed to spawn "${options.command}": ${err.message}\n`);
      resolve(127);
    });
    child.on("close", (code) => {
      resolve(code ?? 0);
    });
  });

  process.off("SIGINT", forwardSignal);
  process.off("SIGTERM", forwardSignal);
  if (!clientClosed) {
    clientRl.close();
  }
  await flushBundle();

  return exitCode;
}
