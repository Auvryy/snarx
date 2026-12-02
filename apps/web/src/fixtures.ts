import hiddenUnicodeRaw from "../../../fixtures/hidden-unicode-hijack.snarx?raw";
import mcpRugPullRaw from "../../../fixtures/mcp-rug-pull.snarx?raw";
import runawayLoopRaw from "../../../fixtures/runaway-loop.snarx?raw";

export interface DemoFixture {
  id: string;
  name: string;
  description: string;
  rawJson: string;
}

export const DEMO_FIXTURES: readonly DemoFixture[] = [
  {
    id: "mcp-rug-pull",
    name: "MCP Rug Pull",
    description: "Mid-session tools/list mutation + .env credential access (SNX-02 + SNX-03)",
    rawJson: mcpRugPullRaw,
  },
  {
    id: "hidden-unicode-hijack",
    name: "Hidden Unicode Hijack",
    description: "Zero-width/bidi prompt injection + ~/.ssh read attempt (SNX-01 + SNX-03)",
    rawJson: hiddenUnicodeRaw,
  },
  {
    id: "runaway-loop",
    name: "Runaway Loop",
    description: "Repeated failing tool call streak burning tokens (SNX-04)",
    rawJson: runawayLoopRaw,
  },
];
