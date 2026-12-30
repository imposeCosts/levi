import { describe, expect, it } from "vitest";
import { summarize } from "../src/commands/logs.js";
import { endLine } from "../src/util/agent-ui.js";
import { formatUsage } from "../src/util/event-print.js";
import { type AgentEndInfo, emit, emptyUsage, initEvents, runUsage, type LeviEvent, withAgent } from "../src/util/events.js";

describe("token usage", () => {
  it("is counted per agent and per run even with no event log and no --debug", async () => {
    const ended: AgentEndInfo[] = [];
    initEvents({ command: "fix", eventLog: false, debug: false, onAgentEnd: (a) => ended.push(a) });

    // Claude Code / API style: one usage event with the totals.
    await withAgent({ role: "fix", backend: "claude-code", label: "opengrep:abc" }, async () => {
      emit("agent.usage", { turns: 9, input_tokens: 6800, cache_read_tokens: 33700, output_tokens: 1700, cost_usd: 0.095 });
      return { text: "ok" };
    });
    // Ollama style: one event per turn, turns as a running count.
    await withAgent({ role: "review", backend: "ollama" }, async () => {
      emit("agent.usage", { turns: 1, input_tokens: 1000, output_tokens: 100 });
      emit("agent.usage", { turns: 2, input_tokens: 1500, output_tokens: 50 });
      return { text: "ok" };
    });
    // Codex: no usage at all, and a failure.
    await expect(withAgent({ role: "test", backend: "codex" }, async () => Promise.reject(new Error("exit 1")))).rejects.toThrow();

    expect(ended.map((a) => [a.role, a.usage.turns, a.usage.input_tokens, a.usage.output_tokens])).toEqual([
      ["fix", 9, 6800, 1700],
      ["review", 2, 2500, 150],
      ["test", 0, 0, 0],
    ]);
    expect(ended[0]!.usage.cost_usd).toBeCloseTo(0.095);
    expect(ended[1]!.usage.cost_usd).toBeUndefined();
    expect(ended[2]).toMatchObject({ error: "exit 1", usage: { reported: false } });

    const total = runUsage();
    expect(total).toMatchObject({ agents: 3, turns: 11, input_tokens: 9300, cache_read_tokens: 33700, output_tokens: 1850, reported: true });
    expect(total.cost_usd).toBeCloseTo(0.095);
  });

  it("formats usage lines", () => {
    expect(formatUsage({ turns: 9, input_tokens: 6800, cache_read_tokens: 33700, output_tokens: 1700, cost_usd: 0.0951, reported: true })).toBe("9 turns · in 6.8k · cache 33.7k · out 1.7k · $0.0951");
    expect(formatUsage({ ...emptyUsage(), agents: 2, turns: 3, input_tokens: 500, output_tokens: 20, reported: true })).toBe("2 agent runs · 3 turns · in 500 · out 20");
    expect(formatUsage(emptyUsage(), "codex")).toBe("usage not reported by codex");
    const line = endLine({
      agent: 1,
      role: "fix",
      backend: "claude-code",
      label: "opengrep:abc src/db.js:4",
      ms: 20800,
      usage: { turns: 9, input_tokens: 6800, cache_read_tokens: 0, output_tokens: 1700, reported: true },
    });
    expect(line).toBe("✓ ✻ Claude Code · fix agent · opengrep:abc src/db.js:4 · 20s · 9 turns · in 6.8k · out 1.7k");
  });

  it("sums tokens for `levi logs`", () => {
    const ev = (type: string, extra: Record<string, unknown> = {}) => ({ t: "", ms: 0, run: "r", seq: 0, src: "cli", pid: 1, type, ...extra }) as LeviEvent;
    const s = summarize([
      ev("run.start", { command: "scan" }),
      ev("agent.usage", { input_tokens: 100, cache_read_tokens: 50, output_tokens: 10 }),
      ev("agent.usage", { input_tokens: 200, output_tokens: 20, cost_usd: 0.01 }),
    ]);
    expect(s).toMatchObject({ inputTokens: 300, cacheReadTokens: 50, outputTokens: 30 });
    expect(s.costUsd).toBeCloseTo(0.01);
  });
});
