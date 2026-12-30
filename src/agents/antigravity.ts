import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Config } from "../config/schema.js";
import { compareVersions } from "../deps/candidates.js";
import { type Role, toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import { versionOf, which } from "../util/exec.js";
import { acpFirst } from "./acp/first.js";
import { sessionDir } from "./acp/session-dir.js";
import type { AgentResult, AgentTask, Backend } from "./backend.js";
import { mcpServerCommand } from "./mcp-config.js";
import { classifyFailure } from "./router.js";
import { type AgentBox, type McpCommand, openAgentBox, type SandboxMounts } from "./sandbox.js";
import { limitNotice } from "./usage-limit.js";

/** The oldest version these limits were checked with. Before 1.5.30, `agy acp` ignored the deny rules below. */
export const MIN_ANTIGRAVITY = "1.6.6";

/** Antigravity's own directory in the home directory, and the login in it (when that is not in the system's keyring). */
const OWN = path.join(".gemini", "antigravity-cli");
const LOGIN = ["antigravity-oauth-token", "antigravity-oauth-token-unified-session"];

/**
 * An agent without tools of its own. The empty list matters: a name in it that Antigravity does not
 * know makes the agent end its turn without a word.
 */
const PROFILE = `---
name: levi
description: Works through levi's tools only
excludeDefaultComponents: true
subagent: false
tools: []
---
Your only tools for files, commands and the project are those of the MCP server \`levi\`.
`;

/** A second layer, should a version offer its own tools all the same. Deny goes before every mode and every allow. */
const PERMISSIONS = {
  allow: ["mcp(levi/*)"],
  deny: ["command(*)", "read_file(*)", "write_file(*)", "read_url(*)", "execute_url(*)"],
};

export interface AntigravityHome {
  dir: string;
  env: Record<string, string>;
  mounts: SandboxMounts;
  /** Whether Antigravity has levi's tools: over ACP it takes a prompt before that. */
  ready: () => boolean;
  remove: () => void;
}

/** Which service the user's account or key belongs to. The other settings stay out: they could loosen the limits. */
function accountSettings(): Record<string, unknown> {
  try {
    const s = JSON.parse(readFileSync(path.join(os.homedir(), OWN, "settings.json"), "utf8")) as Record<string, unknown>;
    return Object.fromEntries(["modelProvider", "gcp"].filter((k) => s[k] !== undefined).map((k) => [k, s[k]]));
  } catch {
    return {};
  }
}

/**
 * A home directory for one run. Antigravity has no switch to leave out the user's MCP servers,
 * plugins, hooks, rules and permissions, which it reads from the home directory. So it gets one
 * that holds only levi's settings, and of the user's own only the login.
 */
export function antigravityHome(workDir: string, cwd: string, mcp: McpCommand, role: Role, cfg: Config): AntigravityHome {
  const dir = mkdtempSync(path.join(workDir, "antigravity-"));
  const own = path.join(dir, OWN);
  const shared = path.join(dir, ".gemini", "config");
  mkdirSync(own, { recursive: true });
  mkdirSync(path.join(shared, "agents"), { recursive: true });
  // A link, not a copy: no login is left behind if levi is killed.
  for (const f of LOGIN) {
    const real = path.join(os.homedir(), OWN, f);
    if (existsSync(real)) symlinkSync(real, path.join(own, f));
  }
  writeFileSync(path.join(own, "settings.json"), JSON.stringify({ ...accountSettings(), agentMode: "", toolPermission: "request-review", disableSlashCommands: true, permissions: PERMISSIONS }));
  writeFileSync(path.join(shared, "agents", "levi.md"), PROFILE);
  const names = toolsFor(role, { cfg }).map((t) => t.name);
  // Without the sandbox Antigravity starts levi itself, which must still find the user's levi settings.
  const env = Object.fromEntries(Object.entries({ HOME: os.homedir(), XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME }).filter((e): e is [string, string] => !!e[1]));
  const levi = {
    ...mcp,
    env,
    // It would give up on a tool after three minutes, and tests can take longer.
    timeoutSeconds: -1,
    // By default the model sees neither names nor arguments, and is told to read them from a file, which it cannot.
    tools: Object.fromEntries(names.map((n) => [n, { eager: true, background: "off" }])),
  };
  writeFileSync(path.join(shared, "mcp_config.json"), JSON.stringify({ mcpServers: { levi } }));
  return {
    dir,
    env: { HOME: dir, AGY_CLI_DISABLE_AUTO_UPDATE: "1" },
    mounts: { cwd, access: "hidden", scratch: [dir] },
    // Antigravity writes down each tool of a server once it has the list.
    ready: () => {
      const listed = path.join(own, "mcp", "levi");
      if (!existsSync(listed)) return false;
      const files = new Set(readdirSync(listed));
      return names.every((n) => files.has(`${n}.json`));
    },
    remove: () => rmSync(dir, { recursive: true, force: true }),
  };
}

export const antigravityEnv = (cfg: Config) => ["GEMINI_API_KEY", ...cfg.backends.antigravity.passEnv];

/** The profile's text is Antigravity's system prompt, and the same for every run; the role goes with the task. */
export const antigravityPrompt = (task: AgentTask) => `${task.system}\n\n---\n\n${task.prompt}`;

export const antigravityBox = (task: AgentTask) => openAgentBox(task.ctx.cfg, "agy", mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true }));

let profileLoads = false;
/** Tests only. */
export const resetAntigravity = () => {
  profileLoads = false;
};

/**
 * `agy acp` says nothing when it does not find the agent it is told to use: it runs its default one,
 * with a shell and file access. So ask first which agents it finds. Once per run of levi, as the
 * profile is always the same.
 */
export async function checkProfile(box: AgentBox, home: AntigravityHome, cfg: Config): Promise<void> {
  if (profileLoads) return;
  const r = await box.run(["agents"], { cwd: home.mounts.cwd, timeoutMs: 60_000, keepEnv: antigravityEnv(cfg), env: home.env, input: "" }, home.mounts);
  if (r.exitCode !== 0 || !r.stdout.split("\n").some((l) => l.trim().split(/\s+/)[0] === "levi"))
    throw new Error(`antigravity is not available: it does not load the agent that limits it to levi's tools${r.stderr.trim() ? ` (${r.stderr.trim().slice(-300)})` : ""}`);
  profileLoads = true;
}

/** Says where the login may be when there is none in a file, and no key was asked for. */
export function loginHint(e: unknown): unknown {
  const why = (e as Error).message;
  if (classifyFailure(why) !== "auth" || accountSettings().modelProvider || LOGIN.some((f) => existsSync(path.join(os.homedir(), OWN, f)))) return e;
  return new Error(`${why}\nantigravity: levi's sandbox has no access to the system's keyring, where \`agy login\` may have put your login: see "Antigravity" in docs/backends.md`, { cause: e });
}

/**
 * The user's own Antigravity CLI (`agy`) with none of its own tools: every file access goes through
 * the levi MCP server for the role, as with Claude Code.
 */
export const antigravityBackend: Backend = {
  name: "antigravity",

  async unavailable() {
    if (!(await which("agy"))) return "`agy` not on PATH";
    const version = /\d+\.\d+\.\d+/.exec((await versionOf("agy")) ?? "")?.[0];
    if (!version) return "`agy --version` gave no version";
    if (compareVersions(version, MIN_ANTIGRAVITY) < 0) return `Antigravity CLI ${version} is too old: levi needs ${MIN_ANTIGRAVITY} (agy update)`;
    if (compareVersions(version, "2.0.0") >= 0) return `Antigravity CLI ${version} is not supported yet: levi's limits were only checked with 1.x`;
    return null;
  },

  run: (task) =>
    acpFirst(
      "antigravity",
      task,
      async (prompted) => (await import("./acp/antigravity.js")).runAntigravityAcp(task, prompted),
      () => runCli(task),
    ),
};

/** Print mode, for when ACP cannot be used or `backends.transport` is `cli`. It refuses an agent it does not find, and waits for levi's tools. */
async function runCli(task: AgentTask): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const cwd = sessionDir();
  const box = await antigravityBox(task);
  const home = antigravityHome(task.ctx.workDir, cwd, box.mcp, task.role, cfg);
  try {
    // Over standard input: one argument may hold only 128 kB.
    const args = ["--no-server", "--agent", "levi", "--input-format", "stream-json", "--output-format", "stream-json"];
    if (cfg.backends.antigravity.model) args.push("--model", cfg.backends.antigravity.model);
    const input = `${JSON.stringify({ event: "user", message: { content: antigravityPrompt(task) } })}\n`;
    const r = await box.run(args, { cwd, timeoutMs: 45 * 60_000, keepEnv: antigravityEnv(cfg), env: home.env, input }, home.mounts);
    const out = parseResult(r.stdout);
    const text = (out?.response ?? "").trim();
    const notice = limitNotice(text);
    if (notice) throw new Error(notice);
    if (out?.status !== "SUCCESS") throw new Error(`antigravity failed (exit ${r.exitCode}): ${(out?.error || text || r.stderr || r.stdout).slice(-800)}`);
    if (text) emit("agent.text", { text });
    const u = out.usage;
    if (u) {
      emit("agent.usage", {
        // Without what came from the cache; the output includes the thinking. Its num_turns counts prompts, not the model's turns.
        input_tokens: u.input_tokens ?? 0,
        cache_read_tokens: u.cache_read_tokens ?? 0,
        output_tokens: u.output_tokens ?? 0,
      });
    }
    return { text, backend: "antigravity" };
  } catch (e) {
    throw loginHint(e);
  } finally {
    box.close();
    home.remove();
  }
}

interface PrintResult {
  status?: string;
  response?: string;
  error?: string;
  usage?: { input_tokens?: number; output_tokens?: number; cache_read_tokens?: number };
}

/** The last `result` event of the stream. */
function parseResult(stdout: string): PrintResult | undefined {
  for (const line of stdout.split("\n").reverse()) {
    try {
      const o = JSON.parse(line) as { event?: unknown; result?: PrintResult } | null;
      if (o?.event === "result" && o.result) return o.result;
    } catch {
      /* not an event */
    }
  }
  return undefined;
}
