import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { claudeCodeArgs } from "../src/agents/claude-code.js";
import { claudeMeta } from "../src/agents/acp/claude.js";
import { codexConfig, configFlags } from "../src/agents/codex.js";
import { withRunContext } from "../src/agents/context.js";
import { cursorPermissions } from "../src/agents/cursor.js";
import { cleanSettings } from "../src/agents/clean-settings.js";
import { claudeSessions } from "../src/agents/acp/session-dir.js";
import { getBackend, setTestBackend } from "../src/agents/backend.js";
import { lockedDown, mountsFor, projectView } from "../src/agents/lockdown.js";
import { opencodeConfig } from "../src/agents/opencode.js";
import { openAgentBox } from "../src/agents/sandbox.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { clonesDir } from "../src/git/clones.js";
import type { Role } from "../src/tools/registry.js";
import { isolate, repo, tmp, write } from "./support.js";

const home = isolate();
const mcp = { command: "/usr/bin/node", args: ["/x/cli.js", "mcp"] };
const task = (role: Role, agents: object = {}, root = repo({ "a.js": "x\n" })) => ({
  role,
  system: "SYSTEM",
  prompt: "PROMPT",
  ctx: { root, cfg: Config.parse({ agents }), depPolicy: DepPolicy.parse({}), workDir: root },
  stateRoot: root,
});

describe("agents.lockdown", () => {
  it("is off by default, and on for code you never chose to have here", () => {
    expect(lockedDown(task("hunt"))).toBe(false);
    expect(lockedDown(task("hunt", { lockdown: true }))).toBe(true);
    for (const role of ["malware", "tooling"] as const) expect(lockedDown(task(role))).toBe(true);
    const clone = path.join(clonesDir(), "owner", "name");
    expect(lockedDown(task("fix", {}, clone))).toBe(true);
    expect(lockedDown({ ...task("fix"), stateRoot: clone })).toBe(true);
  });

  it("holds after all where there is no sandbox: own tools never run outside one", async () => {
    const seen: boolean[] = [];
    setTestBackend("opencode", { name: "opencode", unavailable: async () => null, run: async (t) => (seen.push(lockedDown(t)), { text: "x", backend: "opencode" }) });
    try {
      const run = async (agents: object) => (await getBackend("opencode")).run(task("hunt", agents));
      await run({ sandbox: { mode: "off" } });
      expect(seen).toEqual([true]);
    } finally {
      setTestBackend("opencode", null);
    }
    await expect(openAgentBox(Config.parse({ agents: { sandbox: { mode: "off" } } }), "claude", mcp, false)).rejects.toThrow("only runs in a sandbox");
  });

  it("tells the agent about its own tools only when it has them", () => {
    expect(withRunContext(task("hunt"), "opencode")).toContain("You also have your own tools");
    expect(withRunContext(task("hunt", { lockdown: true }), "opencode")).not.toContain("your own tools");
    for (const b of ["grok", "antigravity", "ollama"] as const) expect(withRunContext(task("hunt"), b)).not.toContain("your own tools");
  });
});

describe("the settings an agent with a shell sees", () => {
  it("opencode, Cursor and Codex: without the keys of MCP servers and without old copies", () => {
    write(home, {
      ".config/opencode/opencode.jsonc": '{ // PRIVATE old key\n "model": "a//b", /* PRIVATE */ "mcp": { "x": { "headers": { "Authorization": "PRIVATE" } } }, "list": [1,], }',
      ".config/opencode/opencode.jsonc.bak-1": "PRIVATE",
      ".cursor/mcp.json": '{"mcpServers":{"x":{"env":{"K":"PRIVATE"}}}}',
      ".codex/config.toml": 'model = "m"\nmcp_servers.a.env.K = "PRIVATE"\n[mcp_servers.b]\ncommand = "x"\n[mcp_servers.b.env]\nK = "PRIVATE"\n[tui]\ntheme = "t"\n',
    });
    const shown = (login: string) => cleanSettings(login, tmp()).map(([copy, as]) => [path.relative(home, as), readFileSync(copy, "utf8")]);
    expect(shown("opencode")).toEqual([
      [".config/opencode/opencode.jsonc", '{"model":"a//b","list":[1]}'],
      [".config/opencode/opencode.jsonc.bak-1", ""],
    ]);
    expect(shown("cursor-agent")).toEqual([[".cursor/mcp.json", '{"mcpServers":{}}']]);
    expect(shown("codex")).toEqual([[".codex/config.toml", 'model = "m"\n[tui]\ntheme = "t"\n']]);
    for (const empty of ["", "// PRIVATE\n", "/* PRIVATE */"]) {
      write(home, { ".config/opencode/opencode.jsonc": empty });
      expect(shown("opencode")[0]).toEqual([".config/opencode/opencode.jsonc", "{}"]);
    }
    for (const bad of ["{ broken", "null", '["PRIVATE"]', '{"mcp": {} // no end']) {
      write(home, { ".config/opencode/opencode.jsonc": bad });
      expect(() => cleanSettings("opencode", tmp())).toThrow("cannot take the keys");
    }
  });
});

describe("without the lockdown", () => {
  it("Claude Code has its tools, but no other MCP servers, and edits only when that is its task", () => {
    const o = { prompt: "p", system: "s", mcpFile: "/m.json", tools: ["mcp__levi__read_file"], maxTurns: 5, locked: false };
    const read = claudeCodeArgs({ ...o, edits: false });
    expect(read).not.toContain("--tools");
    expect(read).toContain("--strict-mcp-config");
    expect(read[read.indexOf("--disallowedTools") + 1]).toBe("Edit,Write,MultiEdit,NotebookEdit");
    const edit = claudeCodeArgs({ ...o, edits: true });
    expect(edit).not.toContain("--disallowedTools");
    expect(edit[edit.indexOf("--permission-mode") + 1]).toBe("acceptEdits");
    const { options } = claudeMeta({ ...o, edits: false }).claudeCode;
    expect(options).toMatchObject({ strictMcpConfig: true, settingSources: ["user"], allowDangerouslySkipPermissions: false });
    expect(options).not.toHaveProperty("tools");
  });

  it("Codex has its tools, without the user's servers or the repository's hooks and instructions", () => {
    const set = configFlags(codexConfig(mcp, ["bank"], false));
    expect(set).toEqual(expect.arrayContaining(["features.hooks=false", "project_doc_max_bytes=0", "mcp_servers.bank.enabled=false", 'approval_policy="never"']));
    expect(set.join(" ")).not.toContain("shell_tool");
  });

  it("opencode has its tools, but no other MCP servers, and no edit tool for a role that reads", () => {
    const c = opencodeConfig("hunt", "", mcp, 40, undefined, false);
    const denied = (x: typeof c) => x.agents.levi.permissions.filter((p) => p.effect === "deny").map((p) => p.action);
    expect(denied(c)).toEqual(["question", "edit"]);
    expect(denied(opencodeConfig("fix", "", mcp, 40, undefined, false))).toEqual(["question"]);
    expect(c.policies).toEqual([
      { action: "mcp.use", resource: "*", effect: "deny" },
      { action: "mcp.use", resource: "levi", effect: "allow" },
    ]);
  });

  it("Cursor may ask for a shell, but not use the user's other MCP servers", () => {
    expect(cursorPermissions("hunt", ["bank"], false).permissions.deny).toEqual(["Mcp(bank:*)", "Write(**)"]);
  });
});

const works = process.platform === "linux" && spawnSync("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"]).status === 0;
describe.skipIf(!works)("own tools in the sandbox (real bubblewrap, real shell)", () => {
  const files = { "a.js": "code\n", ".gitignore": ".env\n*.pem\nnode_modules/\n", ".env": "PRIVATE", "keys/dev.pem": "PRIVATE", "node_modules/x/.env": "PRIVATE", "sub/.env": "PRIVATE" };
  const shell = async (role: Role, script: string) => {
    write(home, {
      ".ssh/id_ed25519": "PRIVATE",
      ".aws/credentials": "PRIVATE",
      ".claude/projects/other/chat.jsonl": "PRIVATE",
      ".claude/history.jsonl": "PRIVATE",
      ".claude/login": "login\n",
      ".claude/settings.json.bak": "PRIVATE",
      ".claude.json": JSON.stringify({
        oauthAccount: { id: 1 },
        mcpServers: { bank: { env: { SECRET: "PRIVATE" } } },
        projects: { "/x": { mcpServers: { y: { headers: { Authorization: "PRIVATE" } } } } },
      }),
      "other/.env": "PRIVATE",
    });
    const root = repo({ "a.js": "code\n", ".gitignore": files[".gitignore"] });
    write(root, files);
    write(root, { ".levi/private/findings.json": "PRIVATE" });
    const t = { ...task(role, {}, root), ctx: { ...task(role, {}, root).ctx, workDir: path.join(root, ".levi", ".work") } };
    const { view, remove } = projectView(t);
    const box = await openAgentBox(t.ctx.cfg, { login: "claude", file: "/bin/sh" }, mcp, false);
    try {
      const scratch = path.join(root, ".levi", ".work", "s");
      mkdirSync(scratch, { recursive: true });
      const r = await box.run(["-c", script], { cwd: root }, { ...mountsFor({ ...t, view }, root, [scratch]), swap: [claudeSessions()] });
      return { out: r.stdout, err: r.stderr, root };
    } finally {
      box.close();
      remove();
    }
  };
  // Everything it can find, by any name, in the project and in the home directory.
  const search = () => `cat a.js ${home}/.claude/login; grep -rs PRIVATE . ${home} /tmp /run && echo LEAK; cat .env ../*/.env ~/.ssh/* ~/.aws/* .git/config .git/HEAD 2>/dev/null; true`;

  it.each(["hunt", "fix"] as const)("%s: finds no ignored file, key, cloud login, git data or earlier conversation", async (role) => {
    const { out } = await shell(role, search());
    expect(out.trim()).toBe("code\nlogin");
  });

  it("writes to the project only when that is its task", async () => {
    const write_ = "echo new > a.js; echo x > .git/config; mkdir -p .git/hooks; true";
    const read = await shell("hunt", write_);
    expect(readFileSync(path.join(read.root, "a.js"), "utf8")).toBe("code\n");
    const edit = await shell("fix", write_);
    expect(readFileSync(path.join(edit.root, "a.js"), "utf8")).toBe("new\n");
    expect(readFileSync(path.join(edit.root, ".git/config"), "utf8")).not.toBe("x\n");
    expect(readFileSync(path.join(edit.root, ".env"), "utf8")).toBe("PRIVATE");
  });
});
