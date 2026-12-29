import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { getBackend, selectBackend, setTestBackend } from "../src/agents/backend.js";
import { mcpServerCommand, writeMcpConfig } from "../src/agents/mcp-config.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import type { Role } from "../src/tools/registry.js";
import { initEvents, parseEvents, runUsage } from "../src/util/events.js";
import { capture, isolate, levi, programs, ran, repo, stubFetch } from "./support.js";
import { fakeBackend } from "./fake-backend.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));

const home = isolate();
let root: string;
let logFile: string;
const jsonl = (...events: unknown[]) => events.map((e) => (typeof e === "string" ? e : JSON.stringify(e))).join("\n");
const events = (type: string) => parseEvents(readFileSync(logFile, "utf8")).filter((e) => e.type === type);

function task(role: Role = "verify", o: Partial<AgentTask> = {}, cfg = Config.parse({})): AgentTask {
  return { role, system: "SYSTEM", prompt: "PROMPT", ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") }, stateRoot: root, ...o };
}

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  capture();
  programs.clear();
  ran.length = 0;
  root = repo({ "src/a.js": "let a = 1;\n", ".gitignore": ".env\n" });
  writeFileSync(path.join(root, ".env"), "SECRET=1\n");
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
});

describe("MCP server command", () => {
  it("starts this same levi for the role, and logs into this run", () => {
    const c = mcpServerCommand("fix", "/work", "/state", { all: true });
    expect(c.command).toBe(process.execPath);
    expect(c.args.join(" ")).toContain("mcp --role fix --root /work --state /state --all --events ");
    const m = writeMcpConfig(path.join(root, ".levi", ".work"), mcpServerCommand("fix", "/work", "/state"));
    expect(JSON.parse(readFileSync(m.file, "utf8")).mcpServers.levi.type).toBe("stdio");
    m.cleanup();
    expect(existsSync(m.file)).toBe(false);
  });

  it("fails clearly without an entry point", () => {
    const saved = process.argv;
    process.argv = [saved[0]!];
    try {
      expect(() => mcpServerCommand("fix", "/w", "/s")).toThrow("cannot locate the levi entry point");
    } finally {
      process.argv = saved;
    }
  });
});

describe("choosing a backend", () => {
  it("says which programs are missing", async () => {
    const cfg = Config.parse({});
    for (const [name, bin] of [["claude-code", "claude"], ["codex", "codex"], ["cursor", "cursor-agent"], ["opencode", "opencode"]] as const) {
      expect(await (await getBackend(name)).unavailable(cfg)).toBe(`\`${bin}\` not on PATH`);
      programs.set(bin, () => "");
      expect(await (await getBackend(name)).unavailable(cfg)).toBeNull();
    }
  });

  it("takes the first available one, or the override", async () => {
    stubFetch([]);
    const cfg = Config.parse({ backends: { order: ["codex", "opencode"] } });
    await expect(selectBackend(cfg)).rejects.toThrow(/no agent backend available:\n {2}codex: .*\n {2}opencode: /);
    await expect(selectBackend(cfg, "codex")).rejects.toThrow("backend codex is not available");
    programs.set("opencode", () => "");
    expect((await selectBackend(cfg)).name).toBe("opencode");
    expect((await selectBackend(cfg, "opencode")).name).toBe("opencode");
  });

  it("adds the run context and counts usage for test doubles too", async () => {
    const b = fakeBackend("codex", () => "hi");
    setTestBackend("codex", b);
    await (await getBackend("codex")).run(task());
    setTestBackend("codex", null);
    expect(b.calls[0]!.system).toMatch(/^SYSTEM\n\n# Run context/);
    expect(runUsage().agents).toBe(1);
  });
});

describe("Claude Code", () => {
  const result = { type: "result", subtype: "success", result: "the answer", session_id: "s1", num_turns: 2, total_cost_usd: 0.5, stop_reason: "end_turn", usage: { input_tokens: 10, output_tokens: 5 }, modelUsage: { opus: { contextWindow: 1000 } } };

  it("runs with levi's tools only, logs the conversation and tracks the session", async () => {
    process.env.ANTHROPIC_API_KEY = "k";
    programs.set("claude", () =>
      jsonl(
        { type: "system", subtype: "init", model: "opus", tools: ["a"], mcp_servers: [{ name: "levi", status: "connected" }] },
        { type: "assistant", message: { content: [{ type: "text", text: "hm" }, { type: "thinking", thinking: "deep" }, { type: "tool_use", name: "mcp__levi__read_file", input: { path: "a" } }], usage: { input_tokens: 100, output_tokens: 150 } } },
        "not json",
        "{broken",
        { no: "type" },
        { ...result, permission_denials: [{ tool: "Bash" }] },
      ),
    );
    const session = {} as { id?: string; contextLeft?: number };
    const r = await (await getBackend("claude-code")).run(task("verify", { session }, Config.parse({ backends: { claudeCode: { model: "opus" } } })));
    delete process.env.ANTHROPIC_API_KEY;
    expect(r).toMatchObject({ text: "the answer", backend: "claude-code" });
    expect(session).toEqual({ id: "s1", contextLeft: 75 });
    const { args, opts } = ran.find((x) => x.cmd === "claude" && x.args[0] === "-p")!;
    expect(args[args.indexOf("--tools") + 1]).toBe("");
    expect(args[args.indexOf("--allowedTools") + 1]).toContain("mcp__levi__read_file");
    expect(args[args.indexOf("--model") + 1]).toBe("opus");
    expect(opts.keepEnv).toContain("ANTHROPIC_API_KEY");
    expect(events("agent.thinking")).toHaveLength(1);
    expect(events("agent.tool_use")[0]).toMatchObject({ tool: "mcp__levi__read_file" });
    expect(events("agent.usage")[0]).toMatchObject({ cost_usd: 0.5, stop_reason: "end_turn", permission_denials: [{ tool: "Bash" }] });
    expect(existsSync(args[args.indexOf("--mcp-config") + 1]!)).toBe(false); // cleaned up
  });

  it("starts over when the session cannot be resumed", async () => {
    const prompts: string[] = [];
    programs.set("claude", (args) => {
      prompts.push(args[1]!);
      return args.includes("--resume") ? { exitCode: 1, stdout: jsonl({ type: "result", is_error: true }) } : jsonl(result);
    });
    const session = { id: "old" };
    const r = await (await getBackend("claude-code")).run(task("chat", { session, resumePrompt: "SHORT" }));
    expect(prompts).toEqual(["SHORT", "PROMPT"]);
    expect(r.text).toBe("the answer");
    expect(session.id).toBe("s1");
  });

  it("reports a run that gave no result, and one that failed", async () => {
    const b = await getBackend("claude-code");
    programs.set("claude", () => ({ exitCode: 1, stderr: "Invalid API key" }));
    await expect(b.run(task())).rejects.toThrow("claude returned no result (exit 1): Invalid API key");
    programs.set("claude", () => jsonl({ type: "result", subtype: "error_max_turns", is_error: true }));
    await expect(b.run(task())).rejects.toThrow("claude failed: error_max_turns");
    expect(events("agent.error")).toHaveLength(2);
  });

  it("takes a spent-usage notice for what it is, not for the answer", async () => {
    const b = await getBackend("claude-code");
    // The CLI reports a spent limit as a successful result whose whole text is the notice.
    programs.set("claude", () =>
      jsonl({ type: "result", subtype: "success", result: "You've hit your 5-hour limit · resets 5:40pm (Africa/Johannesburg)", session_id: "s1", num_turns: 1, total_cost_usd: 0, usage: { input_tokens: 0, output_tokens: 0 } }),
    );
    await expect(b.run(task())).rejects.toThrow("You've hit your 5-hour limit");
    // The same words inside a real answer are just an answer.
    programs.set("claude", () => jsonl({ ...result, result: "I parameterised the query so the input can no longer reach the SQL string. The endpoint also has a 5-hour limit on uploads, which is unrelated." }));
    expect((await b.run(task())).text).toMatch(/^I parameterised/);
  });
});

describe("Codex", () => {
  it("shows it only files git does not ignore, and reads its last message", async () => {
    let seen: { env: boolean; code: boolean } | undefined;
    programs.set("codex", (args) => {
      const cd = args[args.indexOf("--cd") + 1]!;
      seen = { env: existsSync(path.join(cd, ".env")), code: existsSync(path.join(cd, "src/a.js")) };
      writeFileSync(args[args.indexOf("--output-last-message") + 1]!, "done");
      return "";
    });
    const r = await (await getBackend("codex")).run(task("verify", {}, Config.parse({ backends: { codex: { model: "gpt" } } })));
    expect(r).toMatchObject({ text: "done", backend: "codex" });
    expect(seen).toEqual({ env: false, code: true });
    const { args } = ran.find((x) => x.cmd === "codex")!;
    expect(args[args.indexOf("--sandbox") + 1]).toBe("read-only");
    expect(args).toContain("gpt");
    expect(args.at(-1)).toMatch(/^SYSTEM[\s\S]*---\n\nPROMPT$/);
  });

  it("lets the fixer write in the worktree and reports failures", async () => {
    programs.set("codex", () => ({ exitCode: 2, stdout: "boom" }));
    await expect((await getBackend("codex")).run(task("fix"))).rejects.toThrow("codex exec failed (exit 2): boom");
    const { args } = ran.find((x) => x.cmd === "codex")!;
    expect(args[args.indexOf("--sandbox") + 1]).toBe("workspace-write");
    expect(args[args.indexOf("--cd") + 1]).toBe(root);
  });
});

describe("Cursor", () => {
  it("locks down its own tools and other MCP servers for the run", async () => {
    mkdirSync(path.join(home, ".cursor"), { recursive: true });
    writeFileSync(path.join(home, ".cursor", "mcp.json"), JSON.stringify({ mcpServers: { levi: {}, github: {} } }));
    let cli = "";
    programs.set("cursor-agent", (args, o) => {
      if (args[0] === "mcp") return { exitCode: 1, stderr: "no such server" };
      cli = readFileSync(path.join(o.cwd!, ".cursor", "cli.json"), "utf8");
      return jsonl(
        "noise",
        "{broken",
        { type: "system", subtype: "init", model: "auto" },
        { type: "thinking", text: "hmm" },
        { type: "assistant", message: { content: [{ type: "text", text: "partial" }, { type: "thinking", text: "t" }] } },
        { type: "tool_call", subtype: "started", tool_call: { readToolCall: { args: { path: "a" } } } },
        { type: "result", result: "final", subtype: "success", num_turns: 3, total_cost_usd: 0.1, usage: { inputTokens: 7, outputTokens: 2 } },
      );
    });
    // the reviewer has levi tools of its own only when a knowledge source is set; the deps role always has
    const r = await (await getBackend("cursor")).run(task("deps", {}, Config.parse({ backends: { cursor: { model: "gpt" } } })));
    expect(r.text).toBe("final");
    expect(JSON.parse(cli).permissions.deny).toEqual(expect.arrayContaining(["Shell(*)", "Mcp(github:*)", "Write(**)"]));
    expect(ran.filter((x) => x.cmd === "cursor-agent")).toHaveLength(2);
    expect(events("log")).toHaveLength(0);
    expect(events("agent.usage")[0]).toMatchObject({ turns: 3, input_tokens: 7, cost_usd: 0.1 });
    expect(events("agent.tool_use")[0]).toMatchObject({ tool: "read" });
  });

  it("uses ask mode for read-only roles and joins the text without a result", async () => {
    programs.set("cursor-agent", () => jsonl({ type: "assistant", message: { content: [{ type: "text", text: "a" }, { type: "text", text: "b" }] } }, { type: "result" }));
    expect((await (await getBackend("cursor")).run(task("review"))).text).toBe("a\nb");
    expect(ran.find((x) => x.args.includes("--mode"))!.args).toContain("ask");
    expect(events("agent.usage")).toHaveLength(0); // nothing reported, nothing claimed
  });

  it("reports failures", async () => {
    const b = await getBackend("cursor");
    programs.set("cursor-agent", (a) => (a[0] === "mcp" ? "" : jsonl({ type: "result", is_error: true, subtype: "limit" })));
    await expect(b.run(task("fix"))).rejects.toThrow("cursor-agent: usage limit reached");
    programs.set("cursor-agent", (a) => (a[0] === "mcp" ? "" : jsonl({ type: "result", result: "model usage limit reached. Try a different model", subtype: "success" })));
    await expect(b.run(task("fix"))).rejects.toThrow("model usage limit reached");
    programs.set("cursor-agent", () => ({ exitCode: 3, stderr: "not logged in" }));
    await expect(b.run(task("verify"))).rejects.toThrow("cursor-agent failed (exit 3): not logged in");
  });
});

describe("opencode", () => {
  it("passes an inline config that allows only levi's tools", async () => {
    programs.set("opencode", () =>
      jsonl(
        "banner",
        "{broken",
        { type: "step_start" },
        { type: "reasoning", part: { text: "hmm" } },
        { type: "text", part: { text: "thinking aloud" } },
        { type: "tool_use", part: { tool: "levi_read_file", state: { status: "completed", input: { path: "a" } } } },
        { type: "step_finish", part: { cost: 0.2, tokens: { input: 5, output: 1, reasoning: 1, cache: { read: 9, write: 2 } } } },
        { type: "step_start" },
        { type: "text", part: { text: "answer" } },
        { type: "step_finish" },
      ),
    );
    const r = await (await getBackend("opencode")).run(task("verify", {}, Config.parse({ backends: { opencode: { model: "x/y", passEnv: ["MY_TOKEN"] } } })));
    expect(r.text).toBe("answer");
    const { args, opts } = ran.find((x) => x.cmd === "opencode")!;
    expect(args).toContain("x/y");
    expect(opts.keepEnv).toContain("MY_TOKEN");
    const cfg = JSON.parse(opts.env!.OPENCODE_CONFIG_CONTENT!);
    expect(cfg.agents.levi.permissions[0]).toEqual({ action: "*", resource: "*", effect: "deny" });
    expect(events("agent.usage")[0]).toMatchObject({ turns: 2, input_tokens: 7, output_tokens: 2, cache_read_tokens: 9, cost_usd: 0.2 });
    expect(events("agent.thinking")).toHaveLength(1);
  });

  it("reports failures", async () => {
    const b = await getBackend("opencode");
    for (const [error, want] of [[{ data: { message: "quota" } }, "quota"], [{ message: "bad" }, "bad"], [{ type: "E" }, "E"], [undefined, "unknown error"]] as const) {
      programs.set("opencode", () => jsonl({ type: "error", error }));
      await expect(b.run(task())).rejects.toThrow(`opencode failed: ${want}`);
    }
    programs.set("opencode", () => ({ exitCode: 1, stderr: "crash" }));
    await expect(b.run(task())).rejects.toThrow("opencode run failed (exit 1): crash");
  });

  it("does not take partial text for an answer when a limit ends the run", async () => {
    programs.set("opencode", () =>
      jsonl(
        { type: "step_start" },
        { type: "text", part: { text: "looking at the file" } },
        { type: "error", error: { type: "provider.free-limit", message: "OpenCode Go usage limit reached (weekly, resets in 1d 21h)" } },
      ),
    );
    await expect((await getBackend("opencode")).run(task())).rejects.toThrow("OpenCode Go usage limit reached");
  });
});

describe("Anthropic API", () => {
  const message = (o: object) => ({ id: "m", type: "message", role: "assistant", model: "claude-x", content: [{ type: "text", text: "hello" }], stop_reason: "end_turn", stop_sequence: null, usage: { input_tokens: 3, output_tokens: 2 }, ...o });
  const failure = (status: number) => new Response(JSON.stringify({ type: "error", error: { type: "e", message: "no" } }), { status, headers: { "content-type": "application/json", "x-should-retry": "false" } });
  beforeEach(() => void (process.env.ANTHROPIC_API_KEY = "test-key"));

  it("finds credentials in the environment or an ant profile", async () => {
    const b = await getBackend("anthropic-api");
    expect(await b.unavailable(Config.parse({}))).toBeNull();
    delete process.env.ANTHROPIC_API_KEY;
    expect(await b.unavailable(Config.parse({}))).toMatch(/no ANTHROPIC_API_KEY/);
    mkdirSync(path.join(home, ".config", "anthropic"), { recursive: true });
    expect(await b.unavailable(Config.parse({}))).toBeNull();
  });

  it("runs tools for the model and returns its final text", async () => {
    const bodies: Array<{ messages: Array<{ content: unknown }> }> = [];
    stubFetch([
      [/v1\/messages/, (_u: string, init: RequestInit) => {
        bodies.push(JSON.parse(String(init.body)));
        if (bodies.length > 1) return message({});
        return message({
          stop_reason: "tool_use",
          content: [
            { type: "thinking", thinking: "let me look", signature: "s" },
            { type: "tool_use", id: "t1", name: "read_file", input: { path: "src/a.js" } },
            { type: "tool_use", id: "t2", name: "read_file", input: { path: ".env" } },
          ],
        });
      }],
    ]);
    const r = await (await getBackend("anthropic-api")).run(task());
    expect(r).toMatchObject({ text: "hello", backend: "anthropic-api" });
    const sent = JSON.stringify(bodies[1]!.messages);
    expect(sent).toContain("let a = 1;");
    expect(sent).toMatch(/excluded by .gitignore/);
    expect(sent).not.toContain("SECRET=1");
    expect(events("agent.usage")[0]).toMatchObject({ turns: 2, input_tokens: 6, output_tokens: 4 });
  });

  it("says when the answer was cut off or declined", async () => {
    const b = await getBackend("anthropic-api");
    stubFetch([[/v1\/messages/, message({ stop_reason: "max_tokens" })]]);
    expect((await b.run(task())).text).toBe("hello\n[output truncated at max_tokens]");
    stubFetch([[/v1\/messages/, message({ stop_reason: "refusal" })]]);
    await expect(b.run(task())).rejects.toThrow("the model declined this task (no category)");
  });

  it("does not take silence for an answer", async () => {
    const urls = stubFetch([]);
    const cfg = Config.parse({});
    cfg.backends.anthropic.maxIterations = -1; // over before it starts
    await expect((await getBackend("anthropic-api")).run(task("verify", {}, cfg))).rejects.toThrow(/without a message|no message/i);
    expect(urls).toEqual([]);
  });

  it("explains API errors", async () => {
    const b = await getBackend("anthropic-api");
    for (const [status, want] of [[401, /authentication failed: run `ant auth login`/], [429, /rate limit hit/], [400, /Anthropic API error 400/]] as const) {
      stubFetch([[/v1\/messages/, failure(status)]]);
      await expect(b.run(task())).rejects.toThrow(want);
    }
  });
});

describe("Ollama", () => {
  const cfg = Config.parse({ backends: { ollama: { model: "qwen", maxIterations: 2 } } });

  it("needs the server and the model", async () => {
    const b = await getBackend("ollama");
    stubFetch([]);
    expect(await b.unavailable(cfg)).toMatch(/not reachable at http:\/\/127/);
    stubFetch([[/api\/tags/, { models: [{ name: "other:latest" }] }]]);
    expect(await b.unavailable(cfg)).toBe("model qwen not pulled (ollama pull qwen)");
    stubFetch([[/api\/tags/, { models: [{ name: "qwen:latest" }] }]]);
    expect(await b.unavailable(cfg)).toBeNull();
  });

  it("answers tool calls until the model is done or out of turns", async () => {
    const b = await getBackend("ollama");
    const bodies: string[] = [];
    let done = true;
    const call = (name: string, args: object) => ({ function: { name, arguments: args } });
    stubFetch([
      [/api\/chat/, (_u: string, init: RequestInit) => {
        bodies.push(String(init.body));
        if (done && bodies.length === 2) return { message: { role: "assistant", content: "ok" }, done_reason: "stop" };
        return { message: { role: "assistant", content: "", thinking: "hm", tool_calls: [call("read_file", { path: "src/a.js" }), call("nope", {}), call("read_file", { path: "../x" })] } };
      }],
    ]);
    expect(await b.run(task("verify", {}, cfg))).toMatchObject({ text: "ok", backend: "ollama" });
    expect(bodies[1]).toContain("let a = 1;");
    expect(bodies[1]).toContain("ERROR: unknown tool nope");
    expect(bodies[1]).toContain("path escapes the project root");
    done = false;
    bodies.length = 0;
    expect((await b.run(task("verify", {}, cfg))).text).toBe("\n[stopped after 2 iterations]");
  });
});
