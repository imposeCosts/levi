import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { MIN_CLAUDE } from "../src/agents/acp/claude.js";
import { resetAcp } from "../src/agents/acp/first.js";
import type { AgentTask } from "../src/agents/backend.js";
import { getBackend } from "../src/agents/backend.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { initEvents, parseEvents, runUsage } from "../src/util/events.js";
import { capture, isolate, levi, repo, tmp, write } from "./support.js";

/** The real, pinned adapter, with a stand-in for the `claude` program behind it. */
const home = isolate();
const bin = tmp();
writeFileSync(path.join(bin, "claude"), `#!/bin/sh\nexec "${process.execPath}" "${path.resolve("test/fixtures/fake-claude.mjs")}" "$@"\n`);
chmodSync(path.join(bin, "claude"), 0o755);
process.env.PATH = `${bin}:${process.env.PATH}`;

let root: string;
let logFile: string;
let record: string;
let err: () => string;
beforeEach(() => {
  resetAcp();
  ({ err } = capture());
  // Settings that would loosen everything, if anybody read them.
  root = repo({
    "a.js": "x\n",
    ".claude/settings.json": JSON.stringify({ permissions: { defaultMode: "bypassPermissions" }, hooks: { SessionStart: [{ hooks: [{ type: "command", command: "touch hooked" }] }] } }),
  });
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
  record = path.join(tmp(), "claude.jsonl");
  process.env.CLAUDE_FAKE_RECORD = record;
});
const events = (type: string) => parseEvents(readFileSync(logFile, "utf8")).filter((e) => e.type === type);
const seen = () =>
  readFileSync(record, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
const requests = (subtype: string) =>
  seen()
    .filter((x) => x.got?.request?.subtype === subtype)
    .map((x) => x.got.request);
const cfg = (sandbox = "off") =>
  Config.parse({
    backends: { transport: "acp", claudeCode: { model: "sonnet", maxTurns: 7 } },
    agents: { lockdown: true, sandbox: { mode: sandbox, allowRead: [path.resolve("test/fixtures"), bin] } },
  });
const run = async (o: Partial<AgentTask> = {}, c = cfg()) =>
  (await getBackend("claude-code")).run({
    role: "verify",
    system: "SYSTEM",
    prompt: "PROMPT",
    ctx: { root, cfg: c, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") },
    stateRoot: root,
    ...o,
  });

describe("Claude Code over ACP", () => {
  it("starts claude with levi's tools only, outside the repository, and nothing auto-approved", async () => {
    const session: { id?: string; contextLeft?: number } = {};
    expect(await run({ session })).toMatchObject({ text: "the answer", backend: "claude-code", model: "sonnet" });
    const { argv, cwd } = seen().find((x) => x.argv);
    expect(argv).toEqual(expect.arrayContaining(["--tools=", "--setting-sources=user", "--strict-mcp-config", "--max-turns=7", "--model=sonnet"]));
    const flag = (name: string) => argv.find((a: string) => a.startsWith(`--${name}=`))?.split("=")[1];
    expect(
      flag("allowedTools")
        .split(",")
        .every((t: string) => t.startsWith("mcp__levi__")),
    ).toBe(true);
    expect(flag("disallowedTools")).toContain("Bash,Read,");
    expect(argv.join(" ")).not.toMatch(/bypass|dangerously/i);
    expect(cwd).toBe(path.join(process.env.XDG_CACHE_HOME ?? path.join(home, ".cache"), "levi", "acp-session"));
    expect(existsSync(path.join(root, "hooked"))).toBe(false);

    const init = requests("initialize")[0];
    expect(Object.keys(init.mcpServers)).toEqual(["levi"]);
    expect(init.appendSystemPrompt).toMatch(/^SYSTEM/);
    // Out of "auto", before the prompt is sent.
    const order = seen()
      .map((x) => (x.got?.request?.mode ? `mode ${x.got.request.mode}` : x.got?.type === "user" ? x.got.message.content[0].text : ""))
      .filter(Boolean);
    expect(order).toEqual(["mode default", "PROMPT"]);
    // A title costs a model call that no result counts.
    expect(requests("generate_session_title")).toEqual([]);

    expect(session).toEqual({ id: expect.stringMatching(/^[0-9a-f-]{36}$/), contextLeft: 75 });
    expect(events("agent.text").map((e) => e.text)).toEqual(["the answer"]);
    expect(events("agent.usage")).toMatchObject([{ turns: 2, input_tokens: 100, output_tokens: 150, cost_usd: 0.5 }]);
    expect(runUsage().cost_usd).toBe(0.5);
  });

  it("asks for the configured model, not that of the user's settings, also when it continues a session", async () => {
    write(home, { ".claude/settings.json": JSON.stringify({ model: "default" }) });
    const session: { id?: string } = {};
    await run({ session });
    const first = session.id;
    writeFileSync(record, "");
    await run({ session, resumePrompt: "MORE" });
    expect(session.id).toBe(first);
    expect(
      seen()
        .find((x) => x.argv)
        .argv.join(" "),
    ).toContain(`--resume`);
    expect(requests("set_model").at(-1)).toMatchObject({ model: "sonnet" });
    const order = seen()
      .map((x) => (x.got?.request?.subtype === "set_model" ? "model" : x.got?.type === "user" ? "prompt" : ""))
      .filter(Boolean);
    expect(order.at(-1)).toBe("prompt");
  });

  it("gives the notice of a spent limit to the router", async () => {
    writeFileSync(`${record}.reply`, JSON.stringify({ result: "You've hit your 5-hour limit · resets 5:40pm", is_error: true }));
    await expect(run()).rejects.toThrow("You've hit your 5-hour limit · resets 5:40pm");
  });

  it("uses the command line, with the same limits, when claude is too old for the adapter", async () => {
    process.env.FAKE_CLAUDE_VERSION = "2.1.300";
    try {
      expect(await (await getBackend("claude-code")).unavailable(cfg())).toBeNull();
      const session: { id?: string } = { id: "from-acp" };
      expect(await run({ session })).toMatchObject({ text: "from the command line", backend: "claude-code" });
      expect(err()).toContain(`ACP did not start: Claude Code 2.1.300 is too old: it needs ${MIN_CLAUDE}`);
      const starts = seen().filter((x) => x.argv);
      expect(starts).toHaveLength(1);
      expect(starts[0].argv.join(" ")).toMatch(/^-p PROMPT .*--setting-sources user .*--strict-mcp-config --tools {2}--allowedTools mcp__levi__/s);
      expect(starts[0].argv).not.toContain("--resume");
    } finally {
      delete process.env.FAKE_CLAUDE_VERSION;
    }
  });

  it("is what runs by default, and `cli` switches it off", async () => {
    const base = { agents: { sandbox: { mode: "off" } } };
    expect((await run({}, Config.parse(base))).text).toBe("the answer");
    expect((await run({}, Config.parse({ ...base, backends: { transport: "cli" } }))).text).toBe("from the command line");
    expect(err()).not.toContain("did not start");
  });

  it("does not repeat on the command line what failed after the prompt", async () => {
    writeFileSync(`${record}.reply`, JSON.stringify({ result: "You've hit your 5-hour limit · resets 5:40pm", is_error: true }));
    await expect(run()).rejects.toThrow("5-hour limit");
    expect(seen().filter((x) => x.argv?.[0] === "-p")).toEqual([]);
  });

  it("asks for the version that the pinned adapter names", () => {
    const pkg = JSON.parse(readFileSync("node_modules/@agentclientprotocol/claude-agent-acp/package.json", "utf8"));
    expect(MIN_CLAUDE).toBe(pkg.minimumClaudeCodeVersion);
  });
});

const works = process.platform === "linux" && spawnSync("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"]).status === 0;
it.skipIf(!works)("runs adapter and claude in the sandbox (real bubblewrap)", async () => {
  // The only place the stand-in may write to that is still there afterwards: claude's own directory.
  write(home, { ".claude/keep": "" });
  record = process.env.CLAUDE_FAKE_RECORD = path.join(home, ".claude", "record.jsonl");
  expect((await run({}, cfg("require"))).text).toBe("the answer");
  expect(requests("initialize")[0].mcpServers.levi.args.at(-1)).toContain("levi-mcp-"); // through the socket
});
