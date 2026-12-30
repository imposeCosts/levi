import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { resetAcp } from "../src/agents/acp/first.js";
import { resetAntigravity } from "../src/agents/antigravity.js";
import { getBackend } from "../src/agents/backend.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { toolsFor } from "../src/tools/registry.js";
import { initEvents, parseEvents } from "../src/util/events.js";
import { capture, isolate, levi, repo, tmp } from "./support.js";

/**
 * A scripted ACP agent in place of `agy acp`. Like the real one it lists its agents, and writes down
 * levi's tools some time after it has started. Print mode just answers.
 */
const home = isolate();
const bin = tmp();
writeFileSync(
  path.join(bin, "agy"),
  `#!/bin/sh
echo "$*" >> "$FAKE_RECORD.runs"
case "$1" in
  agents) [ -n "$FAKE_NO_AGENT" ] || echo levi; exit 0;;
  acp) ;;
  *) echo '{"event":"result","result":{"status":"SUCCESS","response":"from the command line"}}'; exit 0;;
esac
printf '%s\\n' "$HOME" "$PWD" > "$FAKE_RECORD.start"
(sleep 0.3; echo listed >> "$FAKE_RECORD"; mkdir -p "$HOME/.gemini/antigravity-cli/mcp/levi"; for t in $FAKE_TOOLS; do echo '{}' > "$HOME/.gemini/antigravity-cli/mcp/levi/$t.json"; done) > /dev/null 2>&1 &
exec "${process.execPath}" "${path.resolve("test/fixtures/fake-acp-agent.mjs")}" "$FAKE_SCENARIO" "$FAKE_RECORD"
`,
);
chmodSync(path.join(bin, "agy"), 0o755);
process.env.PATH = `${bin}:${process.env.PATH}`;

let root: string;
let logFile: string;
let record: string;
let err: () => string;
beforeEach(() => {
  resetAcp();
  resetAntigravity();
  delete process.env.FAKE_NO_AGENT;
  ({ err } = capture());
  root = repo({ "a.js": "x\n" });
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
  record = process.env.FAKE_RECORD = path.join(tmp(), "sent.jsonl");
});
const runs = () => readFileSync(`${record}.runs`, "utf8").trim().split("\n");
const run = async (scenario: string) => {
  const cfg = Config.parse({ backends: { antigravity: { model: "b" } }, agents: { sandbox: { mode: "off" } } });
  process.env.FAKE_SCENARIO = scenario;
  process.env.FAKE_TOOLS = toolsFor("verify", { cfg })
    .map((t) => t.name)
    .join(" ");
  return (await getBackend("antigravity")).run({
    role: "verify",
    system: "SYSTEM",
    prompt: "PROMPT",
    ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") },
    stateRoot: root,
  });
};

describe("Antigravity over ACP", () => {
  it("runs as levi's agent, in the mode that approves nothing, once levi's tools are there", async () => {
    expect(await run("default-mode,thoughts")).toMatchObject({ text: "the answer", backend: "antigravity" });
    expect(err()).toBe("");
    expect(runs()).toEqual(["agents", "acp --agent levi --disable-telemetry"]);
    const [dir, cwd] = readFileSync(`${record}.start`, "utf8").split("\n");
    expect(dir).not.toBe(home);
    expect(existsSync(dir!)).toBe(false); // gone again
    expect(cwd!.startsWith(root)).toBe(false);

    const lines = readFileSync(record, "utf8").trim().split("\n");
    const steps = lines.map((l) => (l === "listed" ? l : (JSON.parse(l) as { method?: string }).method));
    // Without levi's answers to the agent, which have no method.
    expect(steps.filter((s) => s && s !== "listed")).toEqual(["initialize", "session/new", "session/set_mode", "session/set_config_option", "session/prompt"]);
    expect(steps.indexOf("listed")).toBeGreaterThanOrEqual(0);
    expect(steps.indexOf("listed")).toBeLessThan(steps.indexOf("session/prompt"));
    expect(lines[steps.indexOf("session/prompt")]).toMatch(/SYSTEM.*---\\n\\nPROMPT/);
    // The thinking is part of the output already.
    const usage = parseEvents(readFileSync(logFile, "utf8")).find((e) => e.type === "agent.usage");
    expect(usage).toMatchObject({ input_tokens: 12, cache_read_tokens: 4, output_tokens: 5 });
  });

  it("does not start ACP when its agent is not found: Antigravity would use the one with a shell", async () => {
    process.env.FAKE_NO_AGENT = "1";
    expect((await run("default-mode")).text).toBe("from the command line");
    expect(runs().some((r) => r.startsWith("acp"))).toBe(false);
    expect(err()).toMatch(/antigravity: using its command line, because ACP did not start: .*does not load the agent/);
  });

  it("does not prompt in another mode", async () => {
    expect((await run("")).text).toBe("from the command line");
    expect(err()).toContain('it has no "default" mode');
    expect(readFileSync(record, "utf8")).not.toContain("session/prompt");
  });
});
