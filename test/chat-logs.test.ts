import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chat } from "../src/commands/chat.js";
import { logs, summarize } from "../src/commands/logs.js";
import { deepMerge, ensureTrust, isTrusted, loadUserConfigRaw, saveUserSettings, userConfigFile, userConfigDir } from "../src/config/user.js";
import { closeTariff, resetTariffSettings, tariffPackage, tariffSettings, tariffTool, validTariffUrl } from "../src/knowledge/tariff.js";
import { startTariffCheck, telemetryEnabled } from "../src/knowledge/telemetry.js";
import { describeTool, configureAgentUi, elapsed, onAgentActivity, onAgentDone } from "../src/util/agent-ui.js";
import { formatEvent } from "../src/util/event-print.js";
import { currentRun, debugMode, emit, emptyUsage, eventsEnabled, initEvents, joinEvents, type LeviEvent, logsDir, mcpEventArgs, pruneLogs, tailEvents, withAgent } from "../src/util/events.js";
import { fitWidth, isVerbose, log, printLine, setLogSink, setStatusLine, setVerbose } from "../src/util/log.js";
import { agents } from "./agents.js";
import { answers, asked, capture, ctrlC, finding, isolate, levi, repo, saveFindings, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

let io: ReturnType<typeof capture>;
let root: string;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  answers.length = asked.length = 0;
  root = tmp();
  setTty(false);
  setTty(false, process.stdout);
  resetTariffSettings();
});
afterEach(() => vi.useRealTimers());

describe("levi chat", () => {
  it("answers one question on stdout", async () => {
    await expect(chat(root, "hi", {})).rejects.toThrow("run `levi init` first");
    const state = levi(root);
    await expect(chat(root, undefined, {})).rejects.toThrow("no terminal");
    const a = agents({ codex: () => "Fix \x1b[31mthe SQL\n" });
    await chat(root, "what first?", {});
    expect(io.out()).toBe("Fix [31mthe SQL");
    expect(a.codex.calls[0]!.prompt).toContain("No open findings recorded.");
    saveFindings(state, [
      finding({ severity: "low", fingerprint: "a" }),
      finding({ file: undefined, line: undefined, packageName: "lodash", fingerprint: "b", severity: "critical" }),
      finding({ file: undefined, line: undefined, fingerprint: "c" }),
    ]);
    await chat(root, "again", { backend: "codex" });
    expect(a.codex.calls[1]!.prompt).toMatch(/Open findings \(3, most severe first\):[\s\S]*critical js.sqli lodash SQL injection\nhigh js.sqli {2}SQL injection\nlow js.sqli src\/db.js:1/);
  });

  it("holds a conversation until you leave", async () => {
    levi(root);
    setTty(true);
    setTty(true, process.stdout);
    let n = 0;
    const a = agents({
      codex: (t) => {
        if (++n === 2) throw new Error("rate limit");
        if (n === 3) t.session!.contextLeft = 42;
        return "**ok**\n\nmore";
      },
    });
    answers.push("one", "two", "", "/help", "/nope", "three", "/clear", "four", "exit");
    await chat(root, undefined, {});
    expect(io.err()).toContain("levi chat");
    expect(io.err()).toContain("rate limit");
    expect(io.err()).toContain("unknown command /nope");
    expect(io.err()).toContain("conversation cleared");
    expect(io.err()).toContain("% context left");
    expect(io.out()).toMatch(/● .*ok/);
    expect(a.codex.calls[2]!.prompt).toContain("Developer: one");
    expect(a.codex.calls[3]!.prompt).not.toContain("Developer: one");
    answers.push(ctrlC());
    await chat(root, undefined, {});
    answers.push(new Error("tty lost"));
    await expect(chat(root, undefined, {})).rejects.toThrow("tty lost");
  });
});

const event = (type: string, o: object = {}): LeviEvent => ({ t: "2026-01-01", ms: 1500, run: "r", seq: 1, src: "cli", pid: 1, type, ...o }) as LeviEvent;
const jsonl = (...e: LeviEvent[]) => `${e.map((x) => JSON.stringify(x)).join("\n")}\n`;

describe("levi logs", () => {
  const runs = (files: Record<string, string>) => {
    mkdirSync(logsDir(root), { recursive: true });
    for (const [f, t] of Object.entries(files)) writeFileSync(path.join(logsDir(root), `${f}.jsonl`), t);
  };

  it("lists the runs", async () => {
    expect(await logs(root, undefined, {})).toBe(0);
    expect(io.err()).toContain("no event logs yet");
    await expect(logs(root, "latest", {})).rejects.toThrow("no event logs yet");
    runs({
      "1-scan": jsonl(
        event("run.start", { command: "scan" }),
        event("agent.start"),
        event("agent.usage", { input_tokens: 2500, output_tokens: 10, cost_usd: 0.5 }),
        event("tool.call"),
        event("tool.result", { isError: true }),
        event("run.end", { exitCode: 1, ms_total: 2000 }),
      ),
      "2-fix": jsonl(event("log")),
      "3-empty": "",
    });
    await logs(root, undefined, {});
    expect(io.out()).toMatch(/1-scan +scan +2.0s +1 +1 +1 \(1\) +2.5k \/ 0 \/ 10 +\$0.500/);
    expect(io.out()).toMatch(/2-fix +\? +1.5s +running\?/);
    expect(summarize([]).ms).toBe(0);
  });

  it("prints one run, filtered", async () => {
    runs({ "1-scan": jsonl(event("log", { msg: "hello", level: "info" }), event("tool.call", { tool: "grep", agent: 2 }), event("exec.start")), "1-deps": jsonl(event("log", { msg: "x" })) });
    await logs(root, "scan", {});
    expect(io.out()).toMatch(/hello[\s\S]*grep/);
    await logs(root, "1-scan", { agent: 2, type: "tool.call, log", json: true });
    expect(JSON.parse(io.out().split("\n").at(-1)!)).toMatchObject({ tool: "grep" });
    await expect(logs(root, "1-", {})).rejects.toThrow('"1-" matches 2 runs');
    await expect(logs(root, "zzz", {})).rejects.toThrow('no run matches "zzz"');
  });

  it("follows a run to its end, or until Ctrl-C", async () => {
    runs({ "1-scan": jsonl(event("log", { msg: "first" })) });
    const p = logs(root, undefined, { follow: true });
    setTimeout(() => appendFileSync(path.join(logsDir(root), "1-scan.jsonl"), jsonl(event("log", { msg: "second" }), event("run.end", { exitCode: 0 }))), 20);
    expect(await p).toBe(0);
    expect(io.out()).toMatch(/first[\s\S]*second[\s\S]*run end/);
    runs({ "2-scan": "" });
    const q = logs(root, "latest", { follow: true });
    process.emit("SIGINT");
    expect(await q).toBe(0);
  });
});

describe("events as text", () => {
  const usage = { ...emptyUsage(), reported: true, input_tokens: 1500, output_tokens: 5, agents: 1 };
  it.each<[LeviEvent, RegExp | null, RegExp?]>([
    [event("run.start", { command: "scan", file: "/l" }), /run scan r {2}log: \/l/],
    [event("run.end", { exitCode: 1, ms_total: 1500, usage, error: "bad" }), /run end exit 1 1.5s · 1 agent run · in 1.5k · out 5 bad/],
    [event("run.end", { exitCode: 0 }), /run end exit 0 0ms$/],
    [event("log", { msg: "x" }), null],
    [event("exec.start"), null],
    [event("exec.end", { cmd: "git", args: ["status"], exitCode: 0, duration: 5 }), /\$ git status exit 0 5ms/],
    [event("exec.end", { cmd: "x", exitCode: 1, timedOut: true }), /\$ x exit 1 TIMEOUT 0ms/, /exit 1/],
    [
      event("agent.start", { agent: 3, role: "fix", backend: "codex", label: "l", system: "S1", prompt: "P1" }),
      /\[a3\] ▶ agent fix · codex · l \(system 2, prompt 2 chars\)/,
      /system:\n.*S1\n.*prompt:\n.*P1/,
    ],
    [event("agent.start", { role: "fix", backend: "codex" }), /system 0/],
    [
      event("agent.init", {
        model: "m",
        tools: 2,
        mcp_servers: [
          { name: "levi", status: "failed" },
          { name: "b", status: "connected" },
        ],
      }),
      /m · 2 tools mcp levi: failed mcp b: connected {2}← the agent cannot reach/,
    ],
    [event("agent.init"), /0 tools/],
    [event("agent.text", { text: "a\nb" }), /💬 a b/, /💬\n.*a\n.*b/],
    [event("agent.thinking", { text: "hm" }), /… hm/, /thinking\n.*hm/],
    [event("agent.thinking", { text: " " }), null],
    [event("agent.tool_use"), null],
    [
      event("agent.usage", { turns: 2, input_tokens: 5, cache_read_tokens: 6, output_tokens: 7, cost_usd: 0.1, model: "m", stop_reason: "end" }),
      /Σ 2 turns · in 5 · cache 6 · out 7 · \$0.1000 · m · stop: end/,
    ],
    [event("agent.usage"), /Σ $/],
    [event("tool.call", { tool: "read", input: { a: 1 }, src: "mcp" }), /→ read \{"a":1\} \(mcp\)/, /→ read/],
    [event("tool.result", { tool: "read", text: "oops", isError: true, duration: 3 }), /✗ read 4 chars, 3ms oops/, /✗ read[\s\S]*oops/],
    [event("tool.result", { tool: "read", chars: 2000 }), /← read 2.0k chars, 0ms$/],
    [event("agent.end", { text: "done", ms_total: 10, usage }), /■ agent done 10ms · 1 agent run.* done/, /agent done[\s\S]*│ done/],
    [event("agent.end"), /agent done 0ms · usage not reported/],
    [event("agent.error", { error: "x" }), /■ agent failed 0ms · usage not reported x/],
    [event("other"), /other \{/],
  ])("%j", (e, short, full) => {
    const s = formatEvent(e);
    if (short) expect(s).toMatch(short);
    else expect(s).toBeNull();
    if (full) expect(formatEvent(e, { full: true })).toMatch(full);
  });
  it("cuts long lines and replays logs", () => {
    expect(formatEvent(event("agent.text", { text: "x".repeat(300) }))).toHaveLength(formatEvent(event("agent.text"))!.length + 161);
    expect(formatEvent(event("log", { level: "warn", msg: "m" }), { includeLog: true })).toMatch(/warn {2}m/);
  });
});

describe("the event log", () => {
  it("is shared with the MCP process", async () => {
    initEvents({ command: "scan" });
    expect([eventsEnabled(), mcpEventArgs()]).toEqual([false, []]);
    await withAgent({}, async () => undefined);
    await withAgent({ role: "x" }, async () => "text");
    mkdirSync(path.join(root, ".levi"));
    const printed: LeviEvent[] = [];
    const { run, file } = initEvents({
      command: "scan",
      stateRoot: root,
      debug: "on",
      printer: (e) => printed.push(e),
      onAgentEnd: () => {
        throw new Error("x");
      },
      onActivity: () => {
        throw new Error("y");
      },
      argv: ["a".repeat(400)],
    });
    expect([debugMode(), eventsEnabled(), currentRun().file]).toEqual(["on", true, file]);
    await withAgent({ role: "fix" }, async () => expect(mcpEventArgs()).toEqual(["--events", file, "--run", run, "--run-start", expect.any(String), "--agent", "1"]));
    expect(mcpEventArgs()).not.toContain("--agent");
    expect(printed[0]!.argv).toEqual([`${"a".repeat(300)}…[+100 chars]`]);
    joinEvents({ file: file!, run, agent: 7, started: 1 });
    emit("tool.call", { tool: "t", nested: { a: { b: { c: { d: { e: { f: { g: { h: 1 } } } } } } } } });
    emit("agent.usage", {});
    expect(JSON.parse(readFileSync(file!, "utf8").trim().split("\n").at(-2)!)).toMatchObject({ src: "mcp", agent: 7, run });
    joinEvents({ file: "/nonexistent/dir/x", run, started: Number.NaN });
    emit("log"); // a log that cannot be written does not stop the run
    initEvents({ command: "x", eventLog: false });
  });

  it("goes without a file when the folder cannot be made", () => {
    write(root, { ".levi/.work": "a file" });
    expect(initEvents({ command: "scan", stateRoot: root }).file).toBeNull();
  });

  it("keeps the newest runs, and tails across partial lines", () => {
    write(root, { "1.jsonl": "", "2.jsonl": "", "3.jsonl": "", "x.txt": "" });
    pruneLogs(root, 2);
    const f = path.join(root, "3.jsonl");
    expect(() => readFileSync(path.join(root, "2.jsonl"))).toThrow();
    const got: string[] = [];
    const stop = tailEvents(f, (e) => got.push(e.type), { filter: (e) => e.type !== "log", intervalMs: 5 });
    writeFileSync(f, `${jsonl(event("log"))}{"type":"a"}\n{"ty`);
    stop();
    expect(got).toEqual(["a"]);
    const early = tailEvents(f, (e) => got.push(e.type));
    early();
    appendFileSync(f, 'pe":"b"}\n');
    early();
    expect(got).toEqual(["a", "log", "a", "b"]);
    tailEvents("/nonexistent", () => {})();
  });
});

describe("the status line", () => {
  const live = async (fn: (w: string[]) => void | Promise<void>) => {
    const w: string[] = [];
    vi.spyOn(process.stderr, "write").mockImplementation((s) => (w.push(String(s)), true));
    setTty(true, process.stderr);
    try {
      await fn(w);
    } finally {
      setStatusLine(null);
      setTty(false, process.stderr);
    }
  };

  it("shows the agents at work", async () => {
    vi.useFakeTimers();
    await live((w) => {
      configureAgentUi({ print: false, live: true });
      onAgentActivity(1, "agent.start", { backend: "codex", role: "fix" });
      onAgentActivity(99, "agent.text", {}); // unknown agent
      const now = () => (vi.advanceTimersByTime(100), w.at(-1));
      expect(now()).toMatch(/◎ Codex fix agent 0s · waiting for the model…/);
      onAgentActivity(1, "agent.init", { model: "m" });
      onAgentActivity(1, "agent.tool_use", { tool: "grep", input: "x" });
      expect(now()).toMatch(/· 1 tool call · → grep x/);
      onAgentActivity(1, "agent.tool_use", { tool: undefined, input: { command: ["git", "log"] } });
      expect(now()).toMatch(/2 tool calls · → tool git log/);
      onAgentActivity(1, "agent.thinking", {});
      expect(now()).toContain("thinking…");
      onAgentActivity(1, "agent.text", {});
      onAgentActivity(1, "agent.usage", { turns: 3 });
      expect(now()).toContain("writing…");
      onAgentActivity(2, "agent.start", { backend: "codex" });
      onAgentActivity(3, "agent.start", { backend: "ollama", role: "verify" });
      expect(now()).toMatch(/3 agents ◎ Codex ×2 ◉ Ollama · fix, agent, verify · 0s · 2 tool calls/);
      printLine("a line");
      expect(w).toContain("\r\x1b[2K");
      const end = { backend: "codex", role: "fix", ms: 1, usage: emptyUsage() };
      for (const agent of [1, 2, 3]) onAgentDone({ agent, ...end });
      const n = w.length;
      vi.advanceTimersByTime(500);
      expect(w).toHaveLength(n);
    });
    expect(elapsed(59_000)).toBe("59s");
    expect(describeTool("t", 5)).toBe("t");
  });

  it("is empty when there is nothing to say", async () => {
    vi.useFakeTimers();
    await live((w) => {
      setStatusLine(() => "");
      setStatusLine(() => "");
      vi.advanceTimersByTime(100);
      expect(w).toEqual([]);
    });
  });

  it("fits the terminal, colours intact", () => {
    expect(fitWidth("abcdef", 4)).toBe("abc…");
    expect(fitWidth("\x1b[31mab\x1b[0mcdef", 4)).toBe("\x1b[31mab\x1b[0mc…");
    expect(fitWidth("\x1bXabcdef", 3)).toBe("\x1bX…");
  });

  it("uses colours on a terminal", async () => {
    vi.resetModules();
    setTty(true, process.stderr);
    delete process.env.NO_COLOR;
    const l = await import("../src/util/log.js");
    setTty(false, process.stderr);
    expect([l.red("x"), l.fg(208)("x"), l.fitWidth("abc", 2)]).toEqual(["\x1b[31mx\x1b[0m", "\x1b[38;5;208mx\x1b[39m", "a…\x1b[0m"]);
  });

  it("prints debug lines only when asked", () => {
    const seen: string[] = [];
    setLogSink((l, m) => seen.push(`${l}:${m}`));
    log.debug("quiet");
    setVerbose(true);
    log.debug("loud");
    expect(isVerbose()).toBe(true);
    setVerbose(false);
    setLogSink(() => {});
    expect(io.err()).toBe("loud");
    expect(seen).toEqual(["debug:quiet", "debug:loud"]);
  });
});

describe("the user's own settings", () => {
  const reset = () => write(userConfigDir(), { "config.yaml": "", "trust.json": "{}" });
  beforeEach(reset);

  it("must be a valid mapping", () => {
    write(userConfigDir(), { "config.yaml": "- a\n" });
    expect(() => loadUserConfigRaw()).toThrow("must be a YAML mapping");
    write(userConfigDir(), { "config.yaml": "backends: 5\n" });
    expect(() => loadUserConfigRaw()).toThrow("is invalid:\n  backends:");
    expect(telemetryEnabled({})).toBe(false);
    write(userConfigDir(), { "config.yaml": "# mine\nknowledge: {tariff: {telemetry: false}}\n" });
    expect(telemetryEnabled({})).toBe(false);
    saveUserSettings([
      [["backends", "codex", "model"], "m"],
      [["agents", "mode"], undefined],
    ]);
    expect(readFileSync(userConfigFile(), "utf8")).toContain("# mine");
    expect(deepMerge({ a: 1 }, undefined)).toEqual({ a: 1 });
    delete process.env.XDG_CONFIG_HOME;
    expect(userConfigDir()).toBe(path.join(process.env.HOME!, ".config", "levi"));
    process.env.XDG_CONFIG_HOME = path.join(process.env.HOME!, ".config");
  });

  const raw = {
    fix: { testCommand: ["make", "x"], worktreeDir: "/tmp/w" },
    backends: { ollama: { host: "http://gpu:1" }, opencode: { passEnv: ["A"] }, cursor: { passEnv: ["B"] } },
    scanners: { rules: ["builtin", "../r"], cryptogrep: { policies: ["~/p"] } },
  };

  it("asks once per value the repository wants to run", async () => {
    await ensureTrust(root, {}, { tty: true });
    await ensureTrust(root, raw, { tty: false });
    expect(asked).toEqual([]);
    answers.push(true, false, false, false, false, false, false);
    await ensureTrust(root, raw, { tty: true });
    expect(asked[0]).toMatch(/^fix.testCommand: levi runs this command to test patches:\n {4}make x/);
    expect(isTrusted(root, "fix.testCommand", ["make", "x"])).toBe(true);
    expect(isTrusted(root, "fix.worktreeDir", "/tmp/w")).toBe(false);
    await ensureTrust("/nonexistent", raw, { tty: false, trustAll: true });
    expect(isTrusted("/nonexistent", "fix.worktreeDir", "/tmp/w")).toBe(true);
    write(userConfigDir(), { "trust.json": "[]", "config.yaml": "- a" });
    expect(isTrusted(root, "fix.testCommand", ["make", "x"])).toBe(false);
    await ensureTrust(root, raw, { tty: true });
    expect(io.err()).toContain("must be a YAML mapping");
  });

  it("wins over an unapproved repository setting", () => {
    const state = levi(repo({ "package.json": '{"scripts":{"test":"node --test"}}', "package-lock.json": "{}" }));
    writeFileSync(
      state.p("config.yaml"),
      JSON.stringify({
        fix: { testCommand: ["npm", "test"], regressionTests: { fileCommand: ["node", "--test", "{files}"] }, worktreeDir: "/elsewhere" },
        backends: { ollama: { host: "http://gpu:1" } },
      }),
    );
    write(userConfigDir(), { "config.yaml": "fix: {worktreeDir: /mine}\nbackends: {ollama: {host: 'http://gpu:1'}}\n" });
    expect(state.config()).toMatchObject({ fix: { testCommand: ["npm", "test"], worktreeDir: "/mine" }, backends: { ollama: { host: "http://gpu:1" } } });
    state.config();
    expect(io.err().match(/ignoring fix.worktreeDir/g)).toHaveLength(1);
  });
});

describe("Tariff client", () => {
  const use = (url: string) => {
    process.env.LEVI_TARIFF_URL = url;
    resetTariffSettings();
  };
  afterEach(() => use("off"));
  const pkg = { ecosystem: "npm" as const, name: "x", version: "1.0.0" };

  it("validates its address", () => {
    expect(() => validTariffUrl("nope")).toThrow("is not a URL");
    expect(() => validTariffUrl("https://u:p@x")).toThrow("must not contain credentials");
    use("http://plain.example");
    expect(tariffSettings()).toBeNull();
  });

  it("explains why it has no answer", async () => {
    expect(await tariffTool("get", {})).toMatchObject({ isError: true, text: expect.stringContaining("not configured") });
    expect(await tariffPackage(pkg)).toMatchObject({ skipped: true });
    const why = async (sources: unknown, vulns: unknown = {}) => {
      use("https://t.example");
      stubFetch([
        [/sources/, sources],
        [/vulns/, vulns],
      ]);
      const r = await tariffPackage(pkg);
      return r.ok ? "ok" : r.error;
    };
    const osv = { sources: [{ id: "osv", items: 1, stale: false }] };
    expect(await why({ sources: [] })).toContain("no OSV package data loaded");
    expect(await why({ sources: [{ id: "osv", items: 1, stale: true }] })).toContain("is stale");
    expect(await why(500)).toBe("Tariff: Tariff HTTP 500: status 500");
    expect(await why(osv, () => new Response('{"error":"bad purl"}', { status: 400 }))).toBe("Tariff: Tariff HTTP 400: bad purl");
    expect(await why(osv, () => new Response('{"x":1}', { status: 400 }))).toContain('400: {"x":1}');
    expect(await why(osv, "x".repeat(1024 * 1024 + 1))).toContain("response too large");
    expect(await why(new Error("refused"))).toContain("refused");
    expect(await tariffPackage(pkg)).toMatchObject({ error: "Tariff: not reachable: refused" }); // not asked again
    expect(await tariffTool("get", {})).toMatchObject({ text: expect.stringContaining("is not reachable: refused") });
    expect(
      await why(osv, {
        results: {
          vulns: [
            { id: "G", aliases: [], affected: "unknown", kev: true, epss: 0.2 },
            { id: "H", aliases: ["CVE-1"], affected: false },
          ],
        },
      }),
    ).toBe("ok");
  });

  it("is checked in the background, and never holds a command up", async () => {
    await startTariffCheck("scan", "1")();
    use("https://t.example");
    stubFetch([]);
    const done = startTariffCheck("scan", "1");
    await vi.waitFor(() => expect(io.err()).toContain("Tariff is not reachable, continuing without it"));
    await done();
    resetTariffSettings();
    stubFetch([[/./, () => new Promise(() => {})]]);
    const before = io.err();
    await startTariffCheck("scan", "1")();
    expect(io.err()).toBe(before);
    await closeTariff();
    // A connection that cannot even be closed is no reason to stop.
    const { StreamableHTTPClientTransport } = await import("@modelcontextprotocol/sdk/client/streamableHttp.js");
    const real = StreamableHTTPClientTransport.prototype.close;
    // Only when levi closes it: the SDK does so as well, and does not expect an error.
    const close = vi.spyOn(StreamableHTTPClientTransport.prototype, "close").mockImplementation(function (this: InstanceType<typeof StreamableHTTPClientTransport>) {
      return /knowledge\/tariff/.test(
        new Error()
          .stack!.split("\n")
          .slice(1, 4)
          .filter((l) => !/chat-logs|node_modules\/(@vitest|vitest|tinyspy)/.test(l))[0] ?? "",
      )
        ? Promise.reject(new Error("gone"))
        : real.call(this);
    });
    resetTariffSettings();
    stubFetch([]);
    expect((await tariffTool("get", {})).text).toContain("is not reachable");
    resetTariffSettings();
    stubFetch([[/./, () => new Promise(() => {})]]);
    const hanging = tariffTool("get", {});
    await vi.waitFor(async () => (await closeTariff(), expect(close.mock.calls.length).toBeGreaterThan(1)));
    void hanging.catch(() => {});
  });
});
