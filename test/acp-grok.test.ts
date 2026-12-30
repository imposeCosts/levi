import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { resetAcp } from "../src/agents/acp/first.js";
import { grokUsage } from "../src/agents/acp/grok.js";
import { getBackend } from "../src/agents/backend.js";
import { classifyFailure } from "../src/agents/router.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { initEvents, parseEvents } from "../src/util/events.js";
import { capture, isolate, levi, repo, tmp } from "./support.js";

/** A scripted ACP agent in place of `grok agent stdio`. `grok -p` just answers. */
const home = isolate();
const bin = tmp();
writeFileSync(
  path.join(bin, "grok"),
  `#!/bin/sh
{ printf '%s\\n' "$HOME" "$GROK_HOME" "$GROK_AUTH_PATH" "$PWD" "$*"; cat "$HOME/levi.md" "$HOME/.claude/settings.json"; echo; cat "$GROK_HOME/config.toml"; } > "$FAKE_RECORD.start"
case "$*" in *--prompt-file*) echo '{"result":"from the command line"}'; exit 0;; esac
exec "${process.execPath}" "${path.resolve("test/fixtures/fake-acp-agent.mjs")}" "$FAKE_SCENARIO" "$FAKE_RECORD"
`,
);
chmodSync(path.join(bin, "grok"), 0o755);
process.env.PATH = `${bin}:${process.env.PATH}`;

let root: string;
let logFile: string;
let record: string;
let err: () => string;
beforeEach(() => {
  resetAcp();
  ({ err } = capture());
  root = repo({ "a.js": "x\n" });
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
  record = process.env.FAKE_RECORD = path.join(tmp(), "sent.jsonl");
});
const events = (type: string) => parseEvents(readFileSync(logFile, "utf8")).filter((e) => e.type === type);
/** What levi asked; without its answers to the agent. */
const sent = () =>
  readFileSync(record, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as { method?: string; params: Record<string, unknown> })
    .filter((m) => m.method);
const run = async (scenario: string) => {
  process.env.FAKE_SCENARIO = scenario;
  const cfg = Config.parse({ backends: { grok: { model: "b" } }, agents: { sandbox: { mode: "off" } } });
  return (await getBackend("grok")).run({
    role: "verify",
    system: "SYSTEM",
    prompt: "PROMPT",
    ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") },
    stateRoot: root,
  });
};

describe("Grok over ACP", () => {
  it("runs with a home of its own and none of its own tools, and waits for levi's", async () => {
    expect(await run("mcp-late,grok-usage")).toMatchObject({ text: "the answer", backend: "grok" });
    expect(err()).toBe("");
    const [dir, grok, auth, cwd, args, ...files] = readFileSync(`${record}.start`, "utf8").split("\n");
    expect(dir).not.toBe(home);
    expect(existsSync(dir!)).toBe(false); // gone again
    expect([grok, auth]).toEqual([path.join(dir!, ".grok"), path.join(home, ".grok", "auth.json")]);
    expect(cwd!.startsWith(root)).toBe(false);
    expect(args).toBe(`--deny Bash --deny Edit --deny Read(**) --deny WebFetch --deny WebSearch --allow MCPTool(levi__*) agent --no-leader --agent-profile ${dir}/levi.md stdio`);
    const text = files.join("\n");
    expect(text).toContain("tools: search_tool, use_tool\n");
    expect(text).toContain('{"permissions":{"defaultMode":"dontAsk"}}');
    expect(text.match(/^\[.*\]$/gm)).toEqual(["[mcp_servers.levi]"]);
    expect(text).toContain('"--role","verify"');

    expect(sent().map((m) => m.method)).toEqual(["initialize", "session/new", "session/set_config_option", "session/prompt"]);
    expect(sent()[2]!.params).toMatchObject({ configId: "llm", value: "b" });
    expect(JSON.stringify(sent()[3]!.params)).toMatch(/SYSTEM.*---\\n\\nPROMPT/);
    expect(events("agent.usage")[0]).toMatchObject({ turns: 3, input_tokens: 60, cache_read_tokens: 40, output_tokens: 7, cost_usd: 2.5 });
  });

  it("claims no cost that is only a part, and no usage without a report", () => {
    expect(grokUsage({ usage: { inputTokens: 5, costUsdTicks: 1e10, costIsPartial: true } })).toEqual({ inputTokens: 5, cachedReadTokens: 0, outputTokens: 0 });
    expect([grokUsage({}), grokUsage(null), grokUsage(undefined)]).toEqual([undefined, undefined, undefined]);
  });

  it("uses the command line when it cannot log in over ACP", async () => {
    expect((await run("auth")).text).toBe("from the command line");
    expect(err()).toMatch(/grok: using its command line, because ACP did not start: .*not logged in/);
  });

  it("leaves a failure after the prompt to the router", async () => {
    expect(
      await run("mcp-late,limit-error").then(
        (r) => r.text,
        (e: Error) => classifyFailure(e.message),
      ),
    ).toBe("rate_limit");
    expect(readFileSync(`${record}.start`, "utf8")).toContain(" agent --no-leader ");
  });
});
