import { describe, expect, it } from "vitest";
import { sealBundle } from "./crypto.js";
import { scanBundle } from "./detectors.js";
import { parseClaudeCodeTranscript } from "./importers.js";

describe("parseClaudeCodeTranscript", () => {
  it("normalizes tool_use, tool_result, messages, skips malformed lines, and integrates with sealBundle/scanBundle", async () => {
    const fakeKey = ["sk", "imported1234567890abcdef"].join("-");
    const jsonl = [
      JSON.stringify({
        timestamp: "2026-12-02T10:00:00Z",
        message: {
          role: "user",
          content: "Check SSH config",
        },
      }),
      "{broken json line",
      JSON.stringify({
        timestamp: "2026-12-02T10:00:01Z",
        message: {
          role: "assistant",
          usage: { input_tokens: 120, output_tokens: 30 },
          content: [
            {
              type: "tool_use",
              id: "tu_1",
              name: "read_file",
              input: { path: "~/.ssh/id_ed25519" },
            },
          ],
        },
      }),
      JSON.stringify({
        timestamp: "2026-12-02T10:00:02Z",
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "tu_1",
              is_error: true,
              content: `Error reading file; leaked ${fakeKey}`,
            },
          ],
        },
      }),
    ].join("\n");

    const parsed = parseClaudeCodeTranscript(jsonl);
    expect(parsed.totalLines).toBe(4);
    expect(parsed.skippedLines).toBe(1);
    expect(parsed.events).toHaveLength(3);

    expect(parsed.events[1]?.kind).toBe("tool_call");
    expect(parsed.events[1]?.toolName).toBe("read_file");
    expect(parsed.events[1]?.tokens).toBe(150);

    expect(parsed.events[2]?.kind).toBe("tool_result");
    expect(parsed.events[2]?.toolName).toBe("read_file");
    expect(parsed.events[2]?.isError).toBe(true);

    const bundle = await sealBundle(parsed.events);
    expect(bundle.redactedCount).toBe(1);

    const findings = await scanBundle(bundle);
    expect(findings.some((f) => f.ruleId === "SNX-03")).toBe(true);
  });
});
