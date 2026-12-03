import {
  DEFAULT_POLICY,
  type HiddenUnicodeAction,
  type PolicyMode,
  type RugPullAction,
  SNARX_SCHEMA_VERSION,
  type SecurityFinding,
  type SensitivePathAction,
  type SnarxEvent,
  type SnarxPolicy,
} from "@snarx/core";
import { type DragEvent, useEffect, useState } from "react";
import {
  type AnalysisResult,
  analyzeBundleText,
  formatPolicyJson,
  parseCommaList,
} from "./inspector.js";

type TimelineFilter = "all" | "actions" | "findings";

function badgeClassForAction(action: string): string {
  if (action === "block") return "badge block";
  if (action === "strip") return "badge strip";
  if (action === "alert") return "badge alert";
  return "badge ok";
}

export function App() {
  const [sourceLabel, setSourceLabel] = useState<string>("");
  const [rawJson, setRawJson] = useState<string>("");
  const [policy, setPolicy] = useState<SnarxPolicy>(DEFAULT_POLICY);
  const [denyToolsInput, setDenyToolsInput] = useState<string>("");
  const [denyPathsInput, setDenyPathsInput] = useState<string>("");
  const [expectedPubKey, setExpectedPubKey] = useState<string>("");
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [selectedSeq, setSelectedSeq] = useState<number>(1);
  const [filter, setFilter] = useState<TimelineFilter>("all");
  const [dragging, setDragging] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    if (!rawJson) {
      setAnalysis(null);
      return;
    }

    void analyzeBundleText(rawJson, policy, expectedPubKey).then((res) => {
      if (cancelled) return;
      setAnalysis(res);
      if (res.ok && res.bundle.events.length > 0) {
        setSelectedSeq((prev) => {
          const exists = res.bundle.events.some((ev) => ev.seq === prev);
          return exists ? prev : (res.bundle.events[0]?.seq ?? 1);
        });
      }
    });

    return () => {
      cancelled = true;
    };
  }, [rawJson, policy, expectedPubKey]);

  const loadFileText = (label: string, text: string) => {
    setSourceLabel(label);
    setRawJson(text);
    setSelectedSeq(1);
  };

  const clearTrace = () => {
    setSourceLabel("");
    setRawJson("");
    setAnalysis(null);
    setSelectedSeq(1);
    setFilter("all");
  };

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    loadFileText(file.name, text);
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    await handleFileUpload(file);
  };

  const downloadPolicy = () => {
    const blob = new Blob([formatPolicyJson(policy)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "snarx.policy.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const resetPolicy = () => {
    setPolicy(DEFAULT_POLICY);
    setDenyToolsInput("");
    setDenyPathsInput("");
  };

  const decisionObjBySeq = new Map<
    number,
    Extract<AnalysisResult, { ok: true }>["replay"]["decisions"][number]["decision"]
  >();
  if (analysis?.ok) {
    for (const d of analysis.replay.decisions) {
      decisionObjBySeq.set(d.seq, d.decision);
    }
  }

  const findingsBySeq = new Map<number, SecurityFinding[]>();
  if (analysis?.ok) {
    for (const f of analysis.findings) {
      const list = findingsBySeq.get(f.seq) ?? [];
      list.push(f);
      findingsBySeq.set(f.seq, list);
    }
  }

  const filteredEvents: SnarxEvent[] = analysis?.ok
    ? analysis.bundle.events.filter((ev) => {
        if (filter === "actions") return decisionObjBySeq.has(ev.seq);
        if (filter === "findings") return findingsBySeq.has(ev.seq);
        return true;
      })
    : [];

  const selectedEvent = analysis?.ok
    ? analysis.bundle.events.find((ev) => ev.seq === selectedSeq)
    : undefined;
  const selectedDecision = selectedEvent ? decisionObjBySeq.get(selectedEvent.seq) : undefined;

  const policyEditor = (
    <aside className="card">
      <h2>Declarative Policy</h2>
      <div className="policy-form">
        <div className="field">
          <label htmlFor="policy-mode">Mode</label>
          <select
            id="policy-mode"
            value={policy.mode}
            onChange={(e) => setPolicy({ ...policy, mode: e.target.value as PolicyMode })}
          >
            <option value="enforce">enforce (block / strip)</option>
            <option value="audit">audit (alert only)</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="policy-rug">On MCP Rug Pull (SNX-02)</label>
          <select
            id="policy-rug"
            value={policy.onRugPull}
            onChange={(e) => setPolicy({ ...policy, onRugPull: e.target.value as RugPullAction })}
          >
            <option value="block">block</option>
            <option value="alert">alert</option>
            <option value="allow">allow</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="policy-unicode">On Hidden Unicode (SNX-01)</label>
          <select
            id="policy-unicode"
            value={policy.onHiddenUnicode}
            onChange={(e) =>
              setPolicy({
                ...policy,
                onHiddenUnicode: e.target.value as HiddenUnicodeAction,
              })
            }
          >
            <option value="strip">strip</option>
            <option value="block">block</option>
            <option value="alert">alert</option>
            <option value="allow">allow</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="policy-path">On Sensitive Path (SNX-03)</label>
          <select
            id="policy-path"
            value={policy.onSensitivePath}
            onChange={(e) =>
              setPolicy({
                ...policy,
                onSensitivePath: e.target.value as SensitivePathAction,
              })
            }
          >
            <option value="block">block</option>
            <option value="alert">alert</option>
            <option value="allow">allow</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="policy-tools">Deny Tools (comma-separated)</label>
          <input
            id="policy-tools"
            type="text"
            placeholder="e.g. bash, shell_exec"
            value={denyToolsInput}
            onChange={(e) => {
              const val = e.target.value;
              setDenyToolsInput(val);
              setPolicy({ ...policy, denyTools: parseCommaList(val) });
            }}
          />
        </div>

        <div className="field">
          <label htmlFor="policy-paths">Deny Path Substrings (comma-separated)</label>
          <input
            id="policy-paths"
            type="text"
            placeholder="e.g. secrets.yaml, id_rsa"
            value={denyPathsInput}
            onChange={(e) => {
              const val = e.target.value;
              setDenyPathsInput(val);
              setPolicy({ ...policy, denyPathPatterns: parseCommaList(val) });
            }}
          />
        </div>

        <div className="field">
          <label htmlFor="policy-errors">Max Consecutive Errors (SNX-04)</label>
          <input
            id="policy-errors"
            type="number"
            min={1}
            max={50}
            value={policy.maxConsecutiveErrors}
            onChange={(e) => {
              const n = Number.parseInt(e.target.value, 10);
              if (Number.isInteger(n) && n >= 1) {
                setPolicy({ ...policy, maxConsecutiveErrors: n });
              }
            }}
          />
        </div>

        <div className="policy-actions">
          <button type="button" className="primary" onClick={downloadPolicy}>
            Download snarx.policy.json
          </button>
          <button type="button" onClick={resetPolicy}>
            Reset
          </button>
        </div>
      </div>
    </aside>
  );

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>snarx</h1>
          <span className="badge">Offline Trace &amp; Policy Inspector</span>
          <span className="badge">schema v{SNARX_SCHEMA_VERSION}</span>
        </div>

        <div className="toolbar">
          <label className="file-label primary">
            Load .snarx
            <input
              className="file-input"
              type="file"
              accept=".snarx,.json,application/json"
              onChange={(e) => {
                void handleFileUpload(e.target.files?.[0]);
                e.currentTarget.value = "";
              }}
            />
          </label>
          {rawJson && (
            <button type="button" onClick={clearTrace}>
              Clear Trace
            </button>
          )}
        </div>
      </header>

      {!rawJson ? (
        <div className="fresh-grid">
          {policyEditor}
          <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
            <div
              className={`empty-dropzone${dragging ? " dragging" : ""}`}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => void handleDrop(e)}
            >
              <h2>Drop a .snarx trace bundle to inspect</h2>
              <p>
                100% offline in your browser. Files are verified locally via Web Crypto API (SHA-256
                hash chain + Ed25519) and never uploaded anywhere.
              </p>
              <label className="file-label primary">
                Choose .snarx File
                <input
                  className="file-input"
                  type="file"
                  accept=".snarx,.json,application/json"
                  onChange={(e) => {
                    void handleFileUpload(e.target.files?.[0]);
                    e.currentTarget.value = "";
                  }}
                />
              </label>
            </div>

            <section className="card">
              <h2>Generate Your First Trace</h2>
              <ol className="steps-list">
                <li>
                  Check your local runtime and Linux sandbox readiness:
                  <br />
                  <code>snarx doctor</code>
                </li>
                <li>
                  Wrap any MCP server with live firewall enforcement and sandbox containment:
                  <br />
                  <code>
                    snarx proxy --sandbox --out session.snarx -- &lt;mcp-command&gt; [args...]
                  </code>
                </li>
                <li>
                  Or import an existing Claude Code session log offline:
                  <br />
                  <code>snarx import session.jsonl --out session.snarx</code>
                </li>
              </ol>
            </section>
          </div>
        </div>
      ) : (
        <>
          <div
            className={`dropzone${dragging ? " dragging" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => void handleDrop(e)}
          >
            <span>
              Loaded: <strong className="mono">{sourceLabel}</strong> — Drag and drop another{" "}
              <span className="mono">.snarx</span> bundle anytime (100% offline).
            </span>
            {analysis?.ok && (
              <span className="mono">rootHash: {analysis.bundle.rootHash.slice(0, 16)}...</span>
            )}
          </div>

          <div className="pubkey-row">
            <label htmlFor="pubkey-input">Trusted Ed25519 Public Key (optional):</label>
            <input
              id="pubkey-input"
              type="text"
              placeholder="Base64 raw Ed25519 public key (leave blank to verify embedded key)"
              value={expectedPubKey}
              onChange={(e) => setExpectedPubKey(e.target.value)}
            />
            {analysis?.ok && analysis.bundle.signature && (
              <button
                type="button"
                onClick={() => setExpectedPubKey(analysis.bundle.signature?.publicKeyBase64 ?? "")}
              >
                Pin Bundle Key
              </button>
            )}
            {expectedPubKey && (
              <button type="button" onClick={() => setExpectedPubKey("")}>
                Clear
              </button>
            )}
          </div>

          {analysis && !analysis.ok && (
            <div className="error-banner">
              <strong>Invalid .snarx bundle:</strong> {analysis.error}
            </div>
          )}

          {analysis?.ok && (
            <>
              <section className="summary-strip">
                <div className="card">
                  <h2>Integrity</h2>
                  <div className={analysis.integrity.valid ? "badge ok" : "badge block"}>
                    {analysis.integrity.valid ? "VERIFIED" : "INTEGRITY FAILED"}
                  </div>
                  <div className="stat-sub">
                    Chain: {analysis.integrity.chainValid ? "ok" : "broken"} | Sig:{" "}
                    {analysis.integrity.signatureValid === null
                      ? "unsigned"
                      : analysis.integrity.signatureValid
                        ? "valid Ed25519"
                        : "invalid"}
                  </div>
                </div>

                <div className="card">
                  <h2>Trace Metrics</h2>
                  <div className="stat-value">{analysis.summary.eventCount} events</div>
                  <div className="stat-sub">
                    Tokens: {analysis.summary.totalTokens} | Redacted:{" "}
                    {analysis.summary.redactedCount}
                  </div>
                </div>

                <div className="card">
                  <h2>Detectors</h2>
                  <div className="stat-value">{analysis.findings.length} findings</div>
                  <div className="stat-sub">
                    crit={analysis.summary.findingsBySeverity.critical}, high=
                    {analysis.summary.findingsBySeverity.high}, med=
                    {analysis.summary.findingsBySeverity.medium}
                  </div>
                </div>

                <div className="card">
                  <h2>Policy Replay ({analysis.replay.policyMode})</h2>
                  <div className="stat-value">{analysis.replay.blockedCount} blocked</div>
                  <div className="stat-sub">
                    stripped={analysis.replay.strippedCount}, alerted={analysis.replay.alertedCount}
                    , allowed={analysis.replay.allowedCount}
                  </div>
                </div>
              </section>

              <div className="workspace-grid">
                {policyEditor}

                <main className="card">
                  <h2>Findings &amp; Event Timeline</h2>

                  {analysis.findings.length > 0 && (
                    <div className="findings-list" style={{ marginBottom: "0.85rem" }}>
                      {analysis.findings.map((f, idx) => (
                        <button
                          key={`${f.ruleId}-${f.seq}-${idx}`}
                          type="button"
                          className="finding-item"
                          onClick={() => setSelectedSeq(f.seq)}
                        >
                          <div className="row-between">
                            <span className={`badge ${f.severity}`}>
                              {f.severity.toUpperCase()} · {f.ruleId}
                            </span>
                            <span className="mono">seq #{f.seq}</span>
                          </div>
                          <strong>{f.title}</strong>
                          <span className="stat-sub">{f.summary}</span>
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="filter-pills">
                    <button
                      type="button"
                      className={filter === "all" ? "active" : ""}
                      onClick={() => setFilter("all")}
                    >
                      All ({analysis.bundle.events.length})
                    </button>
                    <button
                      type="button"
                      className={filter === "actions" ? "active" : ""}
                      onClick={() => setFilter("actions")}
                    >
                      Policy Actions ({analysis.replay.decisions.length})
                    </button>
                    <button
                      type="button"
                      className={filter === "findings" ? "active" : ""}
                      onClick={() => setFilter("findings")}
                    >
                      With Findings ({findingsBySeq.size})
                    </button>
                  </div>

                  <div className="timeline-list">
                    {filteredEvents.map((ev) => {
                      const decision = decisionObjBySeq.get(ev.seq);
                      const action = decision?.action ?? "allow";
                      return (
                        <button
                          key={ev.seq}
                          type="button"
                          className={`event-item${selectedSeq === ev.seq ? " selected" : ""}`}
                          onClick={() => setSelectedSeq(ev.seq)}
                        >
                          <div className="row-between">
                            <span className="mono">
                              #{ev.seq} · {ev.kind}
                              {ev.toolName ? ` · ${ev.toolName}` : ""}
                            </span>
                            <span className={badgeClassForAction(action)}>
                              {action.toUpperCase()}
                              {decision?.ruleId ? ` (${decision.ruleId})` : ""}
                            </span>
                          </div>
                          <span className="stat-sub">
                            {ev.serverName ?? ev.source} · {ev.timestamp}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </main>

                <aside className="card">
                  <h2>Event Inspector</h2>
                  {selectedEvent ? (
                    <>
                      <div className="row-between">
                        <strong className="mono">
                          seq #{selectedEvent.seq} ({selectedEvent.kind})
                        </strong>
                        <span className={badgeClassForAction(selectedDecision?.action ?? "allow")}>
                          {(selectedDecision?.action ?? "allow").toUpperCase()}
                        </span>
                      </div>
                      {selectedDecision && (
                        <p className="stat-sub">
                          <strong>{selectedDecision.ruleId}:</strong> {selectedDecision.reason}
                          {selectedDecision.wouldBlock ? " (would block in enforce mode)" : ""}
                        </p>
                      )}
                      <div className="stat-sub">
                        <div>source: {selectedEvent.source}</div>
                        {selectedEvent.serverName && <div>server: {selectedEvent.serverName}</div>}
                        {selectedEvent.toolName && <div>tool: {selectedEvent.toolName}</div>}
                        <div>hash: {selectedEvent.hash.slice(0, 24)}...</div>
                      </div>
                      <pre className="payload-pre">
                        {JSON.stringify(selectedEvent.payload, null, 2)}
                      </pre>
                    </>
                  ) : (
                    <p className="stat-sub">Select an event from the timeline to inspect.</p>
                  )}
                </aside>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
