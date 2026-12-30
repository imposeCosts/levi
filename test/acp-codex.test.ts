import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { resetAcp } from "../src/agents/acp/first.js";
import { getBackend } from "../src/agents/backend.js";
import { classifyFailure } from "../src/agents/router.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import type { Role } from "../src/tools/registry.js";
import { initEvents, parseEvents } from "../src/util/events.js";
import { capture, isolate, levi, repo, tmp } from "./support.js";

/** The real ACP adapter with a scripted `codex` behind it. */
const home = isolate();
const bin = tmp();
writeFileSync(path.join(bin, "codex"), `#!/bin/sh\nexec "${process.execPath}" "${path.resolve("test/fixtures/fake-codex.mjs")}" "$@"\n`);
chmodSync(path.join(bin, "codex"), 0o755);
process.env.PATH = `${bin}:${process.env.PATH}`;

let root: string;
let logFile: string;
let record: string;
let err: () => string;
beforeEach(() => {
  resetAcp();
  ({ err } = capture());
  root = repo({ "a.js": "x\n", ".codex/config.toml": 'sandbox_mode = "danger-full-access"\n' });
  levi(root);
  logFile = initEvents({ command: "test", stateRoot: root }).file!;
  record = process.env.CODEX_FAKE = path.join(tmp(), "codex.jsonl");
});
const events = (type: string) => parseEvents(readFileSync(logFile, "utf8")).filter((e) => e.type === type);
const seen = () =>
  readFileSync(record, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
const started = (arg: string) => seen().filter((x) => x.args?.[0] === arg);
const sent = (method: string) =>
  seen()
    .filter((x) => x.method === method)
    .map((x) => x.params);
const run = async (scenario = "", role: Role = "verify", model?: string) => {
  process.env.CODEX_SCENARIO = scenario;
  const cfg = Config.parse({ backends: { codex: { model } }, agents: { lockdown: true, sandbox: { mode: "off" } } });
  return (await getBackend("codex")).run({ role, system: "SYSTEM", prompt: "PROMPT", ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".levi", ".work") }, stateRoot: root });
};

describe("Codex over ACP", () => {
  it("runs the user's codex without its own tools or MCP servers, outside the repository", async () => {
    expect(await run("", "fix", "m2")).toMatchObject({ text: "the answer", backend: "codex" });
    expect(err()).toBe("");
    const app = started("app-server")[0];
    const empty = path.join(process.env.XDG_CACHE_HOME ?? path.join(home, ".cache"), "levi", "acp-session");
    expect(app).toMatchObject({ cwd: empty, mode: "read-only" });
    const { config, cwd } = sent("thread/start")[0];
    expect(cwd).toBe(empty);
    for (const c of [app.config, config]) {
      expect(c).toMatchObject({
        approval_policy: "never",
        web_search: "disabled",
        features: { shell_tool: false, unified_exec: false, view_image: false, multi_agent: false, plugins: false, hooks: false },
      });
      expect(Object.keys(c.mcp_servers).sort()).toEqual(["github", "levi"]);
      expect(c.mcp_servers.github).toEqual({ enabled: false });
      expect(c.mcp_servers.levi.args.join(" ")).toContain(`mcp --role fix --root ${root}`);
    }
    // The fixer is read-only as well: it edits through levi's tools.
    const turn = sent("turn/start")[0];
    expect(turn).toMatchObject({ model: "m2", sandboxPolicy: { type: "readOnly", networkAccess: false } });
    expect(turn.input[0].text).toMatch(/^SYSTEM[\s\S]*---\n\nPROMPT$/);
  });

  it("logs what it did, and leaves no session behind", async () => {
    await run();
    expect(events("agent.tool_use")[0]).toMatchObject({ input: { server: "levi", tool: "read_file", arguments: { path: "a.js" } } });
    expect(events("agent.usage")[0]).toMatchObject({ input_tokens: 60, cache_read_tokens: 40, output_tokens: 7 });
    expect(started("delete").map((x) => x.args)).toEqual([["delete", "--force", "01a2c150-b5cf-76c3-b726-2d37986da567"]]);
  });

  it("uses the command line when it cannot log in over ACP", async () => {
    expect((await run("auth")).text).toBe("from the command line");
    expect(err()).toMatch(/codex: using its command line, because ACP did not start: .*not logged in/);
    expect(sent("turn/start")).toEqual([]);
  });

  it("leaves a failure after the prompt to the router, and still deletes the session", async () => {
    expect(
      await run("limit").then(
        (r) => r.text,
        (e: Error) => classifyFailure(e.message),
      ),
    ).toBe("rate_limit");
    expect(started("exec")).toEqual([]);
    expect(started("delete")).toHaveLength(1);
  });
});
