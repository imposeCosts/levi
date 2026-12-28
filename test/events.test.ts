import { appendFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { logStreamEvent, parseStreamLine } from "../src/agents/claude-code.js";
import { summarize } from "../src/commands/logs.js";
import { formatEvent } from "../src/util/event-print.js";
import { emit, initEvents, listRuns, mcpEventArgs, parseEvents, pruneLogs, redact, type LeviEvent, tailEvents, withAgent } from "../src/util/events.js";

const root = mkdtempSync(path.join(os.tmpdir(), "levi-events-"));
mkdirSync(path.join(root, ".levi"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const read = (f: string) => parseEvents(readFileSync(f, "utf8"));

describe("event log", () => {
  it("masks known secret formats", () => {
    const s = redact("key sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAA and ghp_123456789012345678901234567890123456 ok");
    expect(s).not.toContain("AAAAAAAAAAAAAAAAAAAA");
    expect(s).not.toContain("ghp_1234567890");
    expect(s).toContain("[REDACTED:sk-a…]");
    expect(redact("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")).toBe("[REDACTED:----…]");
  });

  it("writes one JSONL file per run, with agent ids that survive parallel agents", async () => {
    const printed: LeviEvent[] = [];
    const { file } = initEvents({ command: "scan", stateRoot: root, debug: "on", printer: (e) => printed.push(e) });
    expect(file).toMatch(/\.levi\/\.work\/logs\/\d{8}-\d{6}-scan-[0-9a-f]{4}\.jsonl$/);
    emit("log", { level: "info", msg: "token ghp_123456789012345678901234567890123456" });
    const agentRun = (n: number) =>
      withAgent({ role: "verify", backend: "test", prompt: `p${n}` }, async () => {
        await new Promise((r) => setTimeout(r, 5 * (3 - n)));
        emit("tool.call", { tool: "read_file", input: { path: `f${n}` } });
        expect(mcpEventArgs()).toEqual(expect.arrayContaining(["--agent", String(n)]));
        return { text: `done ${n}` };
      });
    await Promise.all([agentRun(1), agentRun(2)]);
    await expect(withAgent({ role: "fix" }, async () => Promise.reject(new Error("boom")))).rejects.toThrow("boom");

    const evs = read(file!);
    expect(evs[0]!.type).toBe("run.start");
    expect(JSON.stringify(evs)).not.toContain("ghp_1234567890");
    const calls = evs.filter((e) => e.type === "tool.call");
    expect(calls.map((e) => [e.agent, (e.input as { path: string }).path]).sort()).toEqual([
      [1, "f1"],
      [2, "f2"],
    ]);
    expect(evs.find((e) => e.type === "agent.end" && e.agent === 1)?.text).toBe("done 1");
    expect(evs.find((e) => e.type === "agent.error")).toMatchObject({ agent: 3, error: "boom" });
    expect(evs.map((e) => e.seq)).toEqual(evs.map((_, i) => i + 1));
    expect(printed.length).toBe(evs.length);
  });

  it("tails events another process appends (the MCP server)", async () => {
    const f = path.join(root, "tail.jsonl");
    appendFileSync(f, "");
    const got: string[] = [];
    const stop = tailEvents(f, (e) => got.push(String(e.type)), { intervalMs: 10, filter: (e) => e.src === "mcp" });
    appendFileSync(f, `${JSON.stringify({ type: "tool.call", src: "mcp" })}\n{"type":"tool.res`);
    await new Promise((r) => setTimeout(r, 40));
    appendFileSync(f, `ult","src":"mcp"}\n${JSON.stringify({ type: "log", src: "cli" })}\n`);
    stop();
    expect(got).toEqual(["tool.call", "tool.result"]);
  });

  it("keeps only the newest runs", () => {
    const dir = path.join(root, "prune");
    mkdirSync(dir);
    for (let i = 0; i < 5; i++) appendFileSync(path.join(dir, `2026120${i}-000000-scan-aaaa.jsonl`), "");
    pruneLogs(dir, 3);
    expect(listRuns(path.join(root, "nope"))).toEqual([]);
    expect(readdir(dir)).toEqual(["20261203-000000-scan-aaaa.jsonl", "20261204-000000-scan-aaaa.jsonl"]);
  });
});

function readdir(d: string): string[] {
  return readdirSync(d).sort();
}

describe("Claude Code stream-json", () => {
  it("turns stream lines into agent events", () => {
    const printed: LeviEvent[] = [];
    initEvents({ command: "fix", stateRoot: root, eventLog: false, debug: "on", printer: (e) => printed.push(e) });
    const lines = [
      '{"type":"system","subtype":"init","model":"claude-opus-5-6","tools":["a","b"],"mcp_servers":[{"name":"levi","status":"failed"}]}',
      '{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"Looking at db.js"},{"type":"tool_use","name":"mcp__levi__read_file","input":{"path":"db.js"}}]}}',
      "not json",
      '{"type":"result","subtype":"success","stop_reason":"end_turn","num_turns":3,"total_cost_usd":0.05,"usage":{"input_tokens":10,"cache_creation_input_tokens":90,"cache_read_input_tokens":500,"output_tokens":40},"result":"ok"}',
    ];
    for (const l of lines) {
      const ev = parseStreamLine(l);
      if (ev) logStreamEvent(ev);
    }
    const evs = printed.filter((e) => e.type !== "run.start");
    expect(evs.map((e) => e.type)).toEqual(["agent.init", "agent.thinking", "agent.text", "agent.tool_use", "agent.usage"]);
    expect(evs.at(-1)).toMatchObject({ turns: 3, input_tokens: 100, cache_read_tokens: 500, output_tokens: 40, cost_usd: 0.05 });
    expect(formatEvent(evs[0]!)).toContain("cannot reach levi's tools");
    expect(formatEvent(evs[3]!)).toBeNull(); // shown via the MCP server's tool.call instead
  });
});

describe("logs summary", () => {
  it("counts agents, tool calls, errors and cost", () => {
    const ev = (type: string, extra: Record<string, unknown> = {}) => ({ t: "2026-12-22T00:00:00Z", ms: 0, run: "r", seq: 0, src: "cli", pid: 1, type, ...extra }) as LeviEvent;
    const s = summarize([
      ev("run.start", { command: "fix" }),
      ev("agent.start"),
      ev("tool.call"),
      ev("tool.result", { isError: true }),
      ev("agent.usage", { cost_usd: 0.1 }),
      ev("agent.start"),
      ev("agent.usage", { cost_usd: 0.05 }),
      ev("run.end", { exitCode: 0, ms_total: 1234 }),
    ]);
    expect(s).toMatchObject({ command: "fix", agents: 2, tools: 1, toolErrors: 1, exit: 0, ms: 1234 });
    expect(s.costUsd).toBeCloseTo(0.15);
  });
});
