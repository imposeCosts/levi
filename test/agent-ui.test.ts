import { afterEach, describe, expect, it, vi } from "vitest";
import { Config } from "../src/config/schema.js";
import { agentBadge, agentTarget, configureAgentUi, describeTool, elapsed, onAgentActivity, onAgentDone } from "../src/util/agent-ui.js";
import { emptyUsage } from "../src/util/events.js";

// Colours are off under test (stderr is not a terminal), so lines compare as plain text.

describe("agent badges and destinations", () => {
  it("names each backend with its own icon", () => {
    expect(agentBadge("claude-code")).toBe("✻ Claude Code");
    expect(agentBadge("codex")).toBe("◎ Codex");
    expect(agentBadge("opencode")).toBe("▣ opencode");
    expect(agentBadge("cursor")).toBe("⬢ Cursor");
    expect(agentBadge("antigravity")).toBe("▲ Antigravity");
    expect(agentBadge("ollama")).toBe("◉ Ollama");
    expect(agentBadge("something-new")).toBe("◆ something-new");
  });

  it("says where the code goes", () => {
    const cfg = Config.parse({});
    expect(agentTarget("claude-code", cfg)).toMatchObject({ where: "Anthropic", local: false });
    expect(agentTarget("anthropic-api", cfg)).toMatchObject({ where: "Anthropic API", model: "claude-opus-5-5", local: false });
    expect(agentTarget("codex", cfg)).toMatchObject({ where: "OpenAI", local: false });
    expect(agentTarget("antigravity", cfg)).toMatchObject({ where: "Google", local: false });
    expect(agentTarget("ollama", cfg)).toMatchObject({ where: "this machine", local: true, model: "qwen3-coder" });
  });

  it("treats a remote Ollama host and opencode providers correctly", () => {
    const remote = Config.parse({ backends: { ollama: { host: "https://gpu.example.net:11434" } } });
    expect(agentTarget("ollama", remote)).toMatchObject({ where: "gpu.example.net:11434", local: false });
    const localOc = Config.parse({ backends: { opencode: { model: "ollama/qwen4" } } });
    expect(agentTarget("opencode", localOc)).toMatchObject({ where: "this machine", local: true });
    const remoteOc = Config.parse({ backends: { opencode: { model: "openrouter/some-model" } } });
    expect(agentTarget("opencode", remoteOc)).toMatchObject({ where: "openrouter", local: false });
    expect(agentTarget("opencode", Config.parse({}))).toMatchObject({ where: "opencode's default model" });
  });
});

describe("live status helpers", () => {
  it("formats elapsed time", () => {
    expect(elapsed(4_200)).toBe("4s");
    expect(elapsed(185_000)).toBe("3m 05s");
    expect(elapsed(3_720_000)).toBe("1h 02m");
  });

  it("describes tool calls briefly", () => {
    expect(describeTool("mcp__levi__read_file", { path: "src/api/auth.py" })).toBe("read_file src/api/auth.py");
    expect(describeTool("Run mcp_levi_read_file", { path: "a.py", toolSummary: "t" })).toBe("read_file a.py");
    expect(describeTool("Grep", { pattern: "eval\\(" })).toBe("Grep eval\\(");
    expect(describeTool("Bash", { command: "x".repeat(100) })).toHaveLength("Bash ".length + 60);
    expect(describeTool("detect_stack", {})).toBe("detect_stack");
  });
});

describe("calling and done lines", () => {
  const lines: string[] = [];
  const spy = vi.spyOn(console, "error").mockImplementation((s: string) => void lines.push(String(s)));
  afterEach(() => (lines.length = 0));

  it("prints who is called, where it goes, and the result", () => {
    configureAgentUi({ print: true, live: false });
    onAgentActivity(7, "agent.start", { role: "threat-model", backend: "claude-code", label: "draft", where: "Anthropic", local: false, model: "claude-opus-5-5" });
    onAgentActivity(7, "agent.tool_use", { tool: "mcp__levi__read_file", input: { path: "app.py" } });
    onAgentDone({ agent: 7, role: "threat-model", backend: "claude-code", label: "draft", ms: 75_000, usage: { ...emptyUsage(), turns: 3, input_tokens: 1200, output_tokens: 300, reported: true } });
    expect(lines).toEqual([
      "↗ calling ✻ Claude Code · threat-model agent · draft (→ Anthropic, claude-opus-5-5)",
      "✓ ✻ Claude Code · threat-model agent · draft · 1m 15s · 3 turns · in 1.2k · out 300",
    ]);
  });

  it("says a local model stays on this machine, and shows failures", () => {
    configureAgentUi({ print: true, live: false });
    onAgentActivity(8, "agent.start", { role: "verify", backend: "ollama", where: "this machine", local: true, model: "qwen3-coder" });
    onAgentDone({ agent: 8, role: "verify", backend: "ollama", ms: 2_000, usage: emptyUsage(), error: "connection refused" });
    expect(lines[0]).toBe("↗ calling ◉ Ollama · verify agent (on this machine, qwen3-coder)");
    expect(lines[1]).toContain("✗ ◉ Ollama · verify agent failed: connection refused");
  });

  it("stays quiet in --debug, where the event lines say the same", () => {
    configureAgentUi({ print: false, live: false });
    onAgentActivity(9, "agent.start", { role: "fix", backend: "codex" });
    onAgentDone({ agent: 9, role: "fix", backend: "codex", ms: 1, usage: emptyUsage() });
    expect(lines).toEqual([]);
    spy.mockClear();
  });
});
