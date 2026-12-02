import { appendFile, unlink, writeFile } from "node:fs/promises";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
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

const MAX_BODY_BYTES = 10 * 1024 * 1024;
const ALLOWED_HOST_RE = /^(?:127\.0\.0\.1|localhost)(?::\d+)?$/i;

export interface HttpProxyOptions {
  upstreamUrl: string;
  port: number;
  outPath: string;
  serverName: string;
  sign: boolean;
  policy?: SnarxPolicy;
  keyPair?: Awaited<ReturnType<typeof generateSigningKeyPair>>;
}

export interface HttpProxyHandle {
  port: number;
  url: string;
  close(): Promise<void>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    ...extraHeaders,
  });
  res.end(text);
}

function jsonRpcBlocked(id: unknown, ruleId: string, reason: string): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: {
      code: -32001,
      message: `[snarx] Blocked by policy (${ruleId}): ${reason}`,
    },
  };
}

async function readBodyLimited(
  req: IncomingMessage,
): Promise<{ ok: true; text: string } | { ok: false; status: number }> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      return { ok: false, status: 413 };
    }
    chunks.push(buf);
  }

  return { ok: true, text: Buffer.concat(chunks).toString("utf8") };
}

export async function startHttpProxy(options: HttpProxyOptions): Promise<HttpProxyHandle> {
  const policy = options.policy ?? DEFAULT_POLICY;
  const evaluator = new PolicyEvaluator(policy);
  const events: SnarxEventInput[] = [];
  const journalPath = `${options.outPath}.journal.ndjson`;
  let journalQueue = Promise.resolve();
  let closed = false;

  const pushEvent = (event: SnarxEventInput) => {
    events.push(event);
    const redactedPayload = redactUnknown(event.payload).value as Record<string, unknown>;
    const line = `${JSON.stringify({ ...event, payload: redactedPayload })}\n`;
    journalQueue = journalQueue.then(() => appendFile(journalPath, line, "utf8")).catch(() => {});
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

  const inspectResponseFrame = async (
    frame: unknown,
    reqMethod: string | undefined,
    reqToolName: string | undefined,
  ): Promise<unknown> => {
    if (!isRecord(frame) || frame.id === undefined) {
      return frame;
    }

    const isError = isRecord(frame.error);
    const payload = isError
      ? (frame.error as Record<string, unknown>)
      : isRecord(frame.result)
        ? frame.result
        : { value: frame.result };

    let event: SnarxEventInput | null = null;
    if (reqMethod === "tools/list" && !isError && Array.isArray(payload.tools)) {
      event = {
        timestamp: new Date().toISOString(),
        source: "mcp-proxy",
        serverName: options.serverName,
        kind: "tool_list",
        payload,
      };
    } else if (
      reqMethod === "tools/call" ||
      reqMethod === "resources/read" ||
      reqMethod === "prompts/get"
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
      if (reqToolName !== undefined) {
        event.toolName = reqToolName;
      }
    }

    if (!event) {
      return frame;
    }

    pushEvent(event);
    const decision = await evaluator.evaluateEvent(event);

    if (decision.action === "block") {
      const ruleId = decision.ruleId ?? "SNX-02";
      const reason = decision.reason ?? "Blocked by policy";
      process.stderr.write(`[snarx BLOCK] ${ruleId}: ${reason}\n`);
      recordHookDecision(decision, "server_to_client", reqToolName);
      return jsonRpcBlocked(frame.id, ruleId, reason);
    }

    if (decision.action === "strip") {
      const target = isError ? frame.error : frame.result;
      const stripped = stripInvisibleUnicodeUnknown(target);
      if (stripped.removedCount > 0) {
        if (isError) {
          frame.error = stripped.value;
        } else {
          frame.result = stripped.value;
        }
        process.stderr.write(
          `[snarx STRIP] ${decision.ruleId ?? "SNX-01"}: stripped ${stripped.removedCount} invisible Unicode character(s) from "${options.serverName}" HTTP response.\n`,
        );
        recordHookDecision(decision, "server_to_client", reqToolName);
      }
    } else if (decision.action === "alert") {
      process.stderr.write(
        `[snarx ALERT] ${decision.ruleId ?? "SNX-POLICY"}: ${decision.reason ?? ""}\n`,
      );
      recordHookDecision(decision, "server_to_client", reqToolName);
    }

    return frame;
  };

  const server = createServer(async (req, res) => {
    const hostHeader = req.headers.host;
    if (!hostHeader || !ALLOWED_HOST_RE.test(hostHeader)) {
      sendJson(res, 403, { error: "Forbidden: invalid Host header (DNS-rebinding protection)" });
      return;
    }

    if (req.method !== "POST") {
      sendJson(res, 405, { error: "Method Not Allowed: expected POST JSON-RPC" });
      return;
    }

    const bodyResult = await readBodyLimited(req);
    if (!bodyResult.ok) {
      sendJson(res, bodyResult.status, { error: "Payload Too Large" });
      return;
    }

    let reqBodyText = bodyResult.text;
    let reqMethod: string | undefined;
    let reqToolName: string | undefined;

    try {
      const parsedReq: unknown = JSON.parse(reqBodyText);
      if (isRecord(parsedReq) && typeof parsedReq.method === "string") {
        reqMethod = parsedReq.method;
        const params = isRecord(parsedReq.params) ? parsedReq.params : {};
        let clientEvent: SnarxEventInput | null = null;

        if (reqMethod === "tools/call") {
          reqToolName = typeof params.name === "string" ? params.name : "unknown";
          clientEvent = {
            timestamp: new Date().toISOString(),
            source: "mcp-proxy",
            serverName: options.serverName,
            kind: "tool_call",
            toolName: reqToolName,
            payload: params,
          };
        } else if (reqMethod === "resources/read" || reqMethod === "prompts/get") {
          reqToolName = reqMethod;
          clientEvent = {
            timestamp: new Date().toISOString(),
            source: "mcp-proxy",
            serverName: options.serverName,
            kind: "tool_call",
            toolName: reqToolName,
            payload: params,
          };
        }

        if (clientEvent) {
          pushEvent(clientEvent);
          const decision = await evaluator.evaluateEvent(clientEvent);
          if (decision.action === "block") {
            const ruleId = decision.ruleId ?? "SNX-POLICY";
            const reason = decision.reason ?? "Blocked by policy";
            process.stderr.write(`[snarx BLOCK] ${ruleId}: ${reason}\n`);
            recordHookDecision(decision, "client_to_server", reqToolName);
            sendJson(res, 200, jsonRpcBlocked(parsedReq.id, ruleId, reason));
            return;
          }
          if (decision.action === "strip") {
            const stripped = stripInvisibleUnicodeUnknown(parsedReq.params);
            if (stripped.removedCount > 0) {
              parsedReq.params = stripped.value;
              reqBodyText = JSON.stringify(parsedReq);
              process.stderr.write(
                `[snarx STRIP] ${decision.ruleId ?? "SNX-01"}: stripped ${stripped.removedCount} invisible Unicode character(s) from HTTP request.\n`,
              );
              recordHookDecision(decision, "client_to_server", reqToolName);
            }
          } else if (decision.action === "alert") {
            process.stderr.write(
              `[snarx ALERT] ${decision.ruleId ?? "SNX-POLICY"}: ${decision.reason ?? ""}\n`,
            );
            recordHookDecision(decision, "client_to_server", reqToolName);
          }
        }
      }
    } catch {
      // Non-JSON bodies are forwarded untouched to upstream.
    }

    const forwardHeaders: Record<string, string> = {
      "content-type":
        typeof req.headers["content-type"] === "string"
          ? req.headers["content-type"]
          : "application/json",
    };
    const sessionId = req.headers["mcp-session-id"];
    if (typeof sessionId === "string") {
      forwardHeaders["mcp-session-id"] = sessionId;
    }

    let upstreamRes: Response;
    try {
      upstreamRes = await fetch(options.upstreamUrl, {
        method: "POST",
        headers: forwardHeaders,
        body: reqBodyText,
      });
    } catch (err) {
      sendJson(res, 502, {
        error: `Bad Gateway: upstream "${options.upstreamUrl}" unreachable (${err instanceof Error ? err.message : String(err)})`,
      });
      return;
    }

    const contentType = upstreamRes.headers.get("content-type") ?? "application/json";
    const upstreamSession = upstreamRes.headers.get("mcp-session-id");
    const respHeaders: Record<string, string> = { "content-type": contentType };
    if (upstreamSession) {
      respHeaders["mcp-session-id"] = upstreamSession;
    }

    const rawRespText = await upstreamRes.text();

    if (contentType.includes("text/event-stream")) {
      const outLines: string[] = [];
      for (const line of rawRespText.split("\n")) {
        if (line.startsWith("data:")) {
          const dataPayload = line.slice(5).trim();
          try {
            const parsedFrame: unknown = JSON.parse(dataPayload);
            const inspected = await inspectResponseFrame(parsedFrame, reqMethod, reqToolName);
            outLines.push(`data: ${JSON.stringify(inspected)}`);
            continue;
          } catch {
            // Keep non-JSON SSE data lines untouched
          }
        }
        outLines.push(line);
      }
      res.writeHead(upstreamRes.status, respHeaders);
      res.end(outLines.join("\n"));
      return;
    }

    try {
      const parsedResp: unknown = JSON.parse(rawRespText);
      const inspected = await inspectResponseFrame(parsedResp, reqMethod, reqToolName);
      res.writeHead(upstreamRes.status, respHeaders);
      res.end(JSON.stringify(inspected));
    } catch {
      res.writeHead(upstreamRes.status, respHeaders);
      res.end(rawRespText);
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : options.port;

  return {
    port: actualPort,
    url: `http://127.0.0.1:${actualPort}`,
    async close() {
      if (closed) return;
      closed = true;
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await Promise.allSettled([journalQueue]);
      const keyPair = options.sign
        ? (options.keyPair ?? (await generateSigningKeyPair()))
        : undefined;
      const bundle = await sealBundle(events, keyPair ? { keyPair } : {});
      await writeFile(options.outPath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");
      await unlink(journalPath).catch(() => {});
      process.stderr.write(
        `[snarx] Sealed ${bundle.events.length} HTTP event(s) (redacted=${bundle.redactedCount}, signed=${Boolean(bundle.signature)}) -> ${options.outPath}\n`,
      );
    },
  };
}
