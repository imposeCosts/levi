import { Turn } from "../src/agents/acp/events.js";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { type AcpTask, runAcp } from "../src/agents/acp/client.js";
import { classifyFailure } from "../src/agents/router.js";
import { openAgentBox } from "../src/agents/sandbox.js";
import { Config } from "../src/config/schema.js";
import { initEvents, parseEvents } from "../src/util/events.js";
import { open, type OpenProcess } from "../src/util/exec.js";
import { capture, isolate, levi, repo, tmp, write } from "./support.js";

const home = isolate();
const AGENT = path.resolve("test/fixtures/fake-acp-agent.mjs");
let root: string;
let logFile: string;
let record: string;
let proc: OpenProcess;

beforeEach(() => {
  capture();
  root = repo({ "a.js": "x\n" });
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
  record = path.join(tmp(), "sent.jsonl");
});
const events = (type: string) => parseEvents(readFileSync(logFile, "utf8")).filter((e) => e.type === type);
const sent = (method?: string) =>
  readFileSync(record, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l))
    .filter((m) => !method || m.method === method);
const go = (scenario: string, o: Partial<AcpTask> = {}) => {
  proc = open(process.execPath, [AGENT, scenario, record]);
  return runAcp({ name: "fake", proc, cwd: root, prompt: "PROMPT", timeoutMs: 20_000, ...o });
};
/** The error, and what the router makes of it. */
const failure = async (p: Promise<unknown>) => {
  const e = await p.then(
    () => {
      throw new Error("did not fail");
    },
    (x: Error) => x,
  );
  return [classifyFailure(e.message), e.message];
};

describe("ACP client", () => {
  it("returns the text after the last tool call, and logs the turn", async () => {
    const r = await go("ok", { mcp: { command: "node", args: ["mcp"] }, meta: { k: 1 } });
    expect(r).toEqual({ text: "the answer", stopReason: "end_turn", sessionId: "s1", contextLeft: 75 });
    expect(events("agent.text").map((e) => e.text)).toEqual(["let me look", "the answer"]);
    expect(events("agent.thinking").map((e) => e.text)).toEqual(["hm"]);
    expect(events("agent.tool_use")).toMatchObject([{ tool: "read_file", input: { path: "a.js" } }]);
    expect(events("agent.usage")).toMatchObject([{ input_tokens: 12, cache_read_tokens: 4, output_tokens: 5, cost_usd: 0.5 }]);
    expect(sent("session/new")[0].params).toEqual({ cwd: root, mcpServers: [{ name: "levi", command: "node", args: ["mcp"], env: [] }], _meta: { k: 1 } });
    expect(await proc.exited).toEqual({ exitCode: 0, timedOut: false }); // it left by itself
  });

  it("offers no files and no terminal", async () => {
    await go("ok");
    expect(sent("initialize")[0].params.clientCapabilities).toEqual({ fs: { readTextFile: false, writeTextFile: false }, terminal: false });
  });

  it("claims no usage when none is reported", async () => {
    await go("silent");
    expect(events("agent.usage")).toEqual([]);
  });

  it("sends no prompt before levi's tools are there", async () => {
    const ready = { method: "_x.ai/mcp/server_status", when: (p: unknown) => (p as { name: string }).name === "levi" };
    expect((await go("mcp-late", { ready })).text).toBe("the answer");
    const before = sent("session/prompt").length;
    const gone: string[] = [];
    await expect(go("mcp-never", { ready: { ...ready, timeoutMs: 300 }, onGone: async (id) => void gone.push(id) })).rejects.toThrow("did not start levi's tools");
    expect(sent("session/prompt")).toHaveLength(before);
    expect(gone).toEqual(["s1"]);
  });

  it("refuses every permission request, whatever the agent calls it", async () => {
    expect((await go("ask")).text).toBe('outcome {"outcome":"selected","optionId":"no"}');
    // Without a plain "no" it cancels: "never" could be stored as a rule.
    expect((await go("ask,no-reject")).text).toBe('outcome {"outcome":"cancelled"}');
  });

  it("sets the mode and the model, and fails when it cannot", async () => {
    await go("ok", { mode: "ask", model: "b" });
    expect(sent("session/set_mode")[0].params).toEqual({ sessionId: "s1", modeId: "ask" });
    expect(sent("session/set_config_option")[0].params).toMatchObject({ configId: "llm", value: "b" });
    await expect(go("bare", { mode: "ask" })).rejects.toThrow('has no "ask" mode');
    await expect(go("bare", { model: "b" })).rejects.toThrow("does not let levi choose a model");
    expect(sent("session/prompt")).toHaveLength(1); // only the first run got that far
  });

  it("hands over messages in the agent's own format and then logs nothing itself", async () => {
    const got: unknown[] = [];
    expect((await go("raw", { raw: { method: "_fake/raw", on: (p) => got.push(p) } })).text).toBe("the answer");
    expect(got).toEqual([{ hello: 1 }]);
    expect([...events("agent.text"), ...events("agent.tool_use"), ...events("agent.usage")]).toEqual([]);
  });
});

describe("continuing a session", () => {
  const resume = { id: "s1", prompt: "SHORT" };
  const asked = () => sent("session/prompt")[0].params.prompt[0].text;

  it("sends the short prompt, and does not count the cost again", async () => {
    await go("resume", { resume });
    expect(asked()).toBe("SHORT");
    expect(events("agent.usage")[0]).not.toHaveProperty("cost_usd");
  });

  it("does not take the replayed history for the answer", async () => {
    await go("load", { resume });
    expect(asked()).toBe("SHORT");
    expect(events("agent.text").map((e) => e.text)).toEqual(["let me look", "the answer"]);
  });

  it.each(["resume,gone", "ok"])("starts over with the full prompt when it cannot (%s)", async (scenario) => {
    await go(scenario, { resume });
    expect(asked()).toBe("PROMPT");
  });
});

describe("failures", () => {
  it("are worded so that the router can fall back", async () => {
    expect(await failure(go("auth"))).toEqual(["auth", "fake failed: not logged in: Authentication required"]);
    expect(await failure(go("limit-error"))).toEqual(["rate_limit", "fake failed: rate limit: Internal error: try later"]);
    expect((await failure(go("limit-text")))[0]).toBe("rate_limit");
    expect((await failure(go("v9")))[0]).toBe("unavailable");
  });

  it("say how the program ended", async () => {
    expect(await failure(go("crash"))).toEqual(["other", "fake ended early (exit 3): boom: out of cheese"]);
  });

  it("are not taken for an empty answer", async () => {
    await expect(go("refusal")).rejects.toThrow("stopped without an answer: refusal");
  });

  it("a turn that takes too long is cancelled, then ended", async () => {
    expect(await failure(go("hang", { timeoutMs: 200 }))).toEqual(["unavailable", "fake timed out"]);
    expect(sent("session/cancel")).toHaveLength(1);
    expect((await proc.exited).exitCode).toBe(0);
  });

  it("an agent that ignores everything is killed", async () => {
    const p = go("hang,stubborn", { timeoutMs: 200, cancelMs: 200 });
    await expect(p).rejects.toThrow("timed out");
    expect((await proc.exited).exitCode).not.toBe(0);
  });
});

const works = process.platform === "linux" && spawnSync("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"]).status === 0;
describe.skipIf(!works)("in the sandbox (real bubblewrap)", () => {
  it("talks to an agent that sees its scripts and login, and nothing else", async () => {
    write(home, { ".ssh/id": "PRIVATE", ".claude/login": "own" });
    const scratch = tmp();
    record = path.join(scratch, "sent.jsonl");
    const look = path.join(tmp(), "look.cjs");
    write(path.dirname(look), {
      "look.cjs": `const fs=require("fs");const s=(p)=>{try{return fs.readFileSync(p,"utf8")}catch(e){return e.code}};process.stderr.write(JSON.stringify([s(${JSON.stringify(path.join(home, ".ssh/id"))}),s(${JSON.stringify(path.join(home, ".claude/login"))}),s(${JSON.stringify(path.join(root, "a.js"))})]))`,
    });
    const box = await openAgentBox(Config.parse({}), { login: "claude", file: process.execPath, args: ["-r", look, AGENT], needs: [AGENT, look] }, { command: process.execPath, args: ["-e", ""] });
    try {
      expect(box.sandboxed).toBe(true);
      proc = box.open(["ok", record], { cwd: root }, { cwd: root, access: "hidden", scratch: [scratch] });
      expect((await runAcp({ name: "fake", proc, cwd: root, mcp: box.mcp, prompt: "PROMPT", timeoutMs: 20_000 })).text).toBe("the answer");
      expect(proc.stderrTail()).toBe('["ENOENT","own","ENOENT"]');
      expect(sent("session/new")[0].params.mcpServers[0].args.at(-1)).toContain("levi-mcp-");
    } finally {
      box.close();
    }
  });
});

it("logs the command an agent runs, not only where", () => {
  const n = events("agent.tool_use").length;
  const turn = new Turn({ log: true });
  turn.update({ sessionUpdate: "tool_call", toolCallId: "c", title: "shell", rawInput: { cwd: "/p" } });
  expect(events("agent.tool_use")).toHaveLength(n);
  turn.update({ sessionUpdate: "tool_call_update", toolCallId: "c", rawInput: { command: "ls" } });
  turn.update({ sessionUpdate: "tool_call_update", toolCallId: "c", status: "completed" });
  expect(events("agent.tool_use").slice(n)).toMatchObject([{ tool: "shell", input: { cwd: "/p", command: "ls" } }]);
});
