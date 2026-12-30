import { chmodSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { resetAcp } from "../src/agents/acp/first.js";
import type { AgentTask } from "../src/agents/backend.js";
import { getBackend } from "../src/agents/backend.js";
import { classifyFailure } from "../src/agents/router.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { toolsFor } from "../src/tools/registry.js";
import { initEvents } from "../src/util/events.js";
import { capture, isolate, levi, repo, tmp } from "./support.js";

/** A scripted ACP agent in place of `opencode acp`; SCENARIO says how it behaves. `opencode run` just answers. */
isolate();
const bin = tmp();
writeFileSync(
  path.join(bin, "opencode"),
  `#!/bin/sh\nprintf '%s %s %s' "$1" "$OPENCODE_DISABLE_PROJECT_CONFIG" "$OPENCODE_CONFIG_CONTENT" > "$OPENCODE_FAKE.start"\n[ "$1" = run ] && { echo '{"type":"text","part":{"text":"from the command line"}}'; exit 0; }\nexec "${process.execPath}" "${path.resolve("test/fixtures/fake-acp-agent.mjs")}" "$OPENCODE_SCENARIO" "$OPENCODE_FAKE"\n`,
);
chmodSync(path.join(bin, "opencode"), 0o755);
process.env.PATH = `${bin}:${process.env.PATH}`;

let root: string;
let record: string;
let err: () => string;
beforeEach(() => {
  resetAcp();
  ({ err } = capture());
  root = repo({ "a.js": "x\n" });
  levi(root);
  initEvents({ command: "test", stateRoot: root });
  record = process.env.OPENCODE_FAKE = path.join(tmp(), "sent.jsonl");
});
/** What levi asked; without its answers to the agent. */
const sent = () =>
  readFileSync(record, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as { method?: string; params: Record<string, unknown> })
    .filter((m) => m.method);
const run = async (scenario: string, o: Partial<AgentTask> = {}) => {
  process.env.OPENCODE_SCENARIO = scenario;
  const cfg = Config.parse({ backends: { opencode: { model: "b" } }, agents: { lockdown: true, sandbox: { mode: "off" } } });
  return (await getBackend("opencode")).run({
    role: "verify",
    system: "SYSTEM",
    prompt: "PROMPT",
    ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") },
    stateRoot: root,
    ...o,
  });
};

describe("opencode over ACP", () => {
  it("runs levi's locked-down agent, without a title call, and leaves no session behind", async () => {
    expect(await run("levi,delete")).toMatchObject({ text: "the answer", backend: "opencode" });
    const [, args, off, json] = /^(\S+) (\S+) (.*)/s.exec(readFileSync(`${record}.start`, "utf8"))!;
    expect([args, off]).toEqual(["acp", "1"]);
    const config = JSON.parse(json!);
    expect(config.agents.title).toEqual({ disabled: true });
    expect(config.agents.levi.system).toMatch(/^SYSTEM/);
    const allowed = toolsFor("verify").map((t) => ({ action: `levi_${t.name}`, resource: "*", effect: "allow" }));
    expect(config.agents.levi.permissions).toEqual([{ action: "*", resource: "*", effect: "deny" }, ...allowed]);
    expect(config.policies.slice(0, 2)).toEqual([
      { action: "mcp.use", resource: "*", effect: "deny" },
      { action: "mcp.use", resource: "levi", effect: "allow" },
    ]);

    expect(sent().map((m) => m.method)).toEqual(["initialize", "session/new", "session/set_config_option", "session/set_config_option", "session/prompt", "session/delete"]);
    expect(sent()[2]!.params).toMatchObject({ configId: "how", value: "levi" });
    expect(sent()[3]!.params).toMatchObject({ configId: "llm", value: "b" });
  });

  it("sends nothing unless the levi agent, which holds the limits, is in use", async () => {
    expect((await run("delete")).text).toBe("from the command line");
    expect(err()).toContain('it has no "levi" mode');
    expect(sent().map((m) => m.method)).toEqual(["initialize", "session/new", "session/delete"]);
    resetAcp();
    expect((await run("levi,deaf")).text).toBe("from the command line");
    expect(sent().filter((m) => m.method === "initialize")).toHaveLength(2);
    expect(sent().map((m) => m.method)).not.toContain("session/prompt");
  });

  it("sends the prompt only when opencode has levi's tools", async () => {
    expect((await run("levi,slow-tools")).text).toBe("the answer");
    expect(readdirSync(path.join(root, ".levi", ".work")).filter((f) => f.startsWith("ready-"))).toEqual([]);
  });

  it("uses the command line when it cannot log in over ACP", async () => {
    expect((await run("levi,auth")).text).toBe("from the command line");
    expect(readFileSync(`${record}.start`, "utf8")).toMatch(/^run 1 /);
    expect(err()).toContain("not logged in");
  });

  it("leaves a failure after the prompt to the router", async () => {
    const kind = (s: string) =>
      run(s).then(
        (r) => r.text,
        (e: Error) => classifyFailure(e.message),
      );
    expect(await kind("levi,limit-error")).toBe("rate_limit");
    expect(await kind("levi,crash")).toBe("other");
    expect(readFileSync(`${record}.start`, "utf8")).toMatch(/^acp /);
  });
});
