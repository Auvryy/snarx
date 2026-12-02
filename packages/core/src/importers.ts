import type { SnarxEventInput } from "./schema.js";

export interface ImportTranscriptResult {
  events: SnarxEventInput[];
  skippedLines: number;
  totalLines: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function extractUsageTokens(message: Record<string, unknown>): number | undefined {
  if (!isRecord(message.usage)) return undefined;
  const input = typeof message.usage.input_tokens === "number" ? message.usage.input_tokens : 0;
  const output = typeof message.usage.output_tokens === "number" ? message.usage.output_tokens : 0;
  const total = input + output;
  return total > 0 ? total : undefined;
}

/**
 * Normalizes a Claude Code JSONL session transcript into canonical SnarxEventInput entries.
 * Pure TypeScript with zero filesystem or runtime dependencies.
 */
export function parseClaudeCodeTranscript(jsonlText: string): ImportTranscriptResult {
  const lines = jsonlText.split(/\r?\n/);
  const events: SnarxEventInput[] = [];
  const toolNamesById = new Map<string, string>();
  let skippedLines = 0;
  let totalLines = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    totalLines += 1;

    let entry: unknown;
    try {
      entry = JSON.parse(trimmed);
    } catch {
      skippedLines += 1;
      continue;
    }

    if (!isRecord(entry)) {
      skippedLines += 1;
      continue;
    }

    const timestamp =
      typeof entry.timestamp === "string" ? entry.timestamp : new Date(0).toISOString();
    const message = isRecord(entry.message) ? entry.message : entry;
    const role =
      typeof message.role === "string"
        ? message.role
        : typeof entry.type === "string"
          ? entry.type
          : "unknown";
    const tokens = extractUsageTokens(message);
    const content = message.content;

    if (typeof content === "string") {
      if (content.trim().length > 0) {
        const msgEvent: SnarxEventInput = {
          timestamp,
          source: "claude-code",
          kind: "message",
          actor: role,
          payload: { text: content },
        };
        if (tokens !== undefined) {
          msgEvent.tokens = tokens;
        }
        events.push(msgEvent);
      }
      continue;
    }

    if (!Array.isArray(content)) {
      continue;
    }

    const textParts: string[] = [];
    for (const block of content) {
      if (!isRecord(block) || typeof block.type !== "string") continue;

      if (block.type === "tool_use") {
        const toolName = typeof block.name === "string" ? block.name : "unknown";
        const toolUseId = typeof block.id === "string" ? block.id : undefined;
        if (toolUseId) {
          toolNamesById.set(toolUseId, toolName);
        }
        const input = isRecord(block.input) ? block.input : { raw: block.input };
        const callEvent: SnarxEventInput = {
          timestamp,
          source: "claude-code",
          kind: "tool_call",
          actor: role,
          toolName,
          payload: toolUseId ? { toolUseId, input } : { input },
        };
        if (tokens !== undefined) {
          callEvent.tokens = tokens;
        }
        events.push(callEvent);
      } else if (block.type === "tool_result") {
        const toolUseId = typeof block.tool_use_id === "string" ? block.tool_use_id : undefined;
        const resolvedTool = toolUseId ? toolNamesById.get(toolUseId) : undefined;
        const isError = Boolean(block.is_error);
        const resultEvent: SnarxEventInput = {
          timestamp,
          source: "claude-code",
          kind: "tool_result",
          actor: role,
          isError,
          payload: toolUseId ? { toolUseId, content: block.content } : { content: block.content },
        };
        if (resolvedTool !== undefined) {
          resultEvent.toolName = resolvedTool;
        }
        events.push(resultEvent);
      } else if (block.type === "text" && typeof block.text === "string" && block.text.trim()) {
        textParts.push(block.text);
      }
    }

    if (textParts.length > 0) {
      const textEvent: SnarxEventInput = {
        timestamp,
        source: "claude-code",
        kind: "message",
        actor: role,
        payload: { text: textParts.join("\n") },
      };
      if (tokens !== undefined) {
        textEvent.tokens = tokens;
      }
      events.push(textEvent);
    }
  }

  return { events, skippedLines, totalLines };
}
