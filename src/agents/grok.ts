import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Config } from "../config/schema.js";
import { compareVersions } from "../deps/candidates.js";
import { emit } from "../util/events.js";
import { versionOf, which } from "../util/exec.js";
import { acpFirst } from "./acp/first.js";
import { sessionDir } from "./acp/session-dir.js";
import type { AgentResult, AgentTask, Backend } from "./backend.js";
import { mcpServerCommand } from "./mcp-config.js";
import { type McpCommand, openAgentBox, type SandboxMounts } from "./sandbox.js";
import { limitNotice } from "./usage-limit.js";

/** The oldest version these limits were checked with. */
export const MIN_GROK = "1.0.118";

const absolute = (p: string | undefined) => (p && path.isAbsolute(p) ? p : undefined);
/** The user's login. Grok renews it there. */
const loginFile = () => absolute(process.env.GROK_AUTH_PATH) ?? path.join(absolute(process.env.GROK_HOME) ?? path.join(os.homedir(), ".grok"), "auth.json");

/** The two tools through which Grok reaches MCP servers, and none of its own. */
const PROFILE =
  "---\nname: levi\ndescription: Works through levi's tools only\ntools: search_tool, use_tool\n---\nYour only tools are those of the MCP server `levi`: find them with search_tool, call them with use_tool.\n";

/**
 * A second layer, should a version offer its own tools all the same. Grok reads files without
 * asking in every mode, so that is denied by name; "dontAsk" refuses whatever is not allowed.
 * `--tools` is no help: `grok agent stdio` ignores it (1.0.118).
 */
const RULES = ["--deny", "Bash", "--deny", "Edit", "--deny", "Read(**)", "--deny", "WebFetch", "--deny", "WebSearch", "--allow", "MCPTool(levi__*)"];

export interface GrokHome {
  dir: string;
  profile: string;
  env: Record<string, string>;
  mounts: SandboxMounts;
  remove: () => void;
}

/**
 * A home directory for one run. Grok reads the user's whole Claude Code and Cursor setup from the
 * home directory: it starts those MCP servers and plugins, and runs their hooks. So it gets a home
 * that holds only levi's settings, and of the user's own only the login.
 */
export function grokHome(workDir: string, cwd: string, mcp: McpCommand): GrokHome {
  const dir = mkdtempSync(path.join(workDir, "grok-"));
  const home = path.join(dir, ".grok");
  const login = loginFile();
  mkdirSync(home);
  mkdirSync(path.join(dir, ".claude"));
  // Grok's own documentation names this file for "deny by default".
  writeFileSync(path.join(dir, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: "dontAsk" } }));
  // Without the sandbox Grok starts levi itself, which must still find the user's levi settings.
  const own = Object.entries({ HOME: os.homedir(), XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME }).filter((e): e is [string, string] => !!e[1]);
  const toml = ["[mcp_servers.levi]", `command = ${JSON.stringify(mcp.command)}`, `args = ${JSON.stringify(mcp.args)}`, `env = { ${own.map(([k, v]) => `${k} = ${JSON.stringify(v)}`).join(", ")} }`];
  writeFileSync(path.join(home, "config.toml"), `${toml.join("\n")}\n`);
  const profile = path.join(dir, "levi.md");
  writeFileSync(profile, PROFILE);
  const off = ["CLAUDE", "CURSOR", "CODEX"].flatMap((v) => ["SKILLS", "RULES", "AGENTS", "MCPS", "HOOKS"].map((k) => [`GROK_${v}_${k}_ENABLED`, "0"]));
  return {
    dir,
    profile,
    env: {
      ...Object.fromEntries(off),
      HOME: dir,
      GROK_HOME: home,
      GROK_AUTH_PATH: login,
      // MCP servers and settings that come with the account or the environment.
      GROK_MANAGED_MCPS_ENABLED: "0",
      GROK_CONFIG: "",
      GROK_CONFIG_PATH: "",
      GROK_AGENT: "",
      GROK_MEMORY: "0",
      GROK_DISABLE_AUTOUPDATER: "1",
      // Analytics and the upload of session traces, which hold the code Grok was shown.
      GROK_TELEMETRY_ENABLED: "0",
      GROK_TELEMETRY_TRACE_UPLOAD: "0",
      GROK_TITLE_REFRESH: "0",
    },
    // The usual places of the login are mounted with the program's own directories.
    mounts: { cwd, access: "hidden", scratch: [dir, ...(absolute(process.env.GROK_AUTH_PATH) && existsSync(path.dirname(login)) ? [path.dirname(login)] : [])] },
    remove: () => rmSync(dir, { recursive: true, force: true }),
  };
}

export const grokArgs = (acp: { profile: string }) => [...RULES, "agent", "--no-leader", "--agent-profile", acp.profile, "stdio"];

export const grokEnv = (cfg: Config) => ["XAI_API_KEY", ...cfg.backends.grok.passEnv];

/** Grok has no separate place for role instructions that both ways of running it share. */
export const grokPrompt = (task: AgentTask) => `${task.system}\n\n---\n\n${task.prompt}`;

export const grokBox = (task: AgentTask) => openAgentBox(task.ctx.cfg, "grok", mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true }));

/**
 * The user's own Grok (`grok`, their login or XAI_API_KEY) with none of its own tools: every file
 * access goes through the levi MCP server for the role, as with Claude Code.
 */
export const grokBackend: Backend = {
  name: "grok",

  async unavailable() {
    if (!(await which("grok"))) return "`grok` not on PATH";
    const version = /\d+\.\d+\.\d+/.exec((await versionOf("grok")) ?? "")?.[0];
    if (!version) return "`grok --version` gave no version";
    if (compareVersions(version, MIN_GROK) < 0) return `Grok ${version} is too old: levi needs ${MIN_GROK}`;
    // The "unified" Grok can run a session in a background service, which does not load the profile above.
    if (compareVersions(version, "2.0.0") >= 0) return `Grok ${version} is not supported yet: levi's limits were only checked with 1.x (npm i -g @xai-official/grok)`;
    return null;
  },

  run: (task) =>
    acpFirst(
      "grok",
      task,
      async (prompted) => (await import("./acp/grok.js")).runGrokAcp(task, prompted),
      () => runCli(task),
    ),
};

/** `grok -p`, for when ACP cannot be used or `backends.transport` is `cli`. */
async function runCli(task: AgentTask): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const cwd = sessionDir();
  const box = await grokBox(task);
  const home = grokHome(task.ctx.workDir, cwd, box.mcp);
  try {
    // In a file: one argument may hold only 128 kB.
    const prompt = path.join(home.dir, "prompt.txt");
    writeFileSync(prompt, grokPrompt(task));
    const args = [...RULES, "--permission-mode", "dontAsk", "--agent", home.profile, "--output-format", "json", "--prompt-file", prompt];
    if (cfg.backends.grok.model) args.push("--model", cfg.backends.grok.model);
    const r = await box.run(args, { cwd, timeoutMs: 45 * 60_000, keepEnv: grokEnv(cfg), env: home.env, input: "" }, home.mounts);
    const out = parseGrok(r.stdout);
    const text = (out?.result ?? out?.text ?? "").trim();
    const notice = limitNotice(text);
    if (notice) throw new Error(notice);
    if (!out || out.is_error || (r.exitCode !== 0 && !text)) throw new Error(`grok failed (exit ${r.exitCode}): ${(text || r.stderr || r.stdout).slice(-800)}`);
    if (text) emit("agent.text", { text });
    const u = out.usage;
    if (u) {
      emit("agent.usage", {
        ...(out.num_turns !== undefined ? { turns: out.num_turns } : {}),
        input_tokens: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0),
        cache_read_tokens: u.cache_read_input_tokens ?? 0,
        output_tokens: u.output_tokens ?? 0,
        ...(out.total_cost_usd ? { cost_usd: out.total_cost_usd } : {}),
      });
    }
    return { text, backend: "grok" };
  } finally {
    box.close();
    home.remove();
  }
}

interface GrokResult {
  text?: string;
  result?: string;
  is_error?: boolean;
  num_turns?: number;
  total_cost_usd?: number;
  usage?: { input_tokens?: number; cache_read_input_tokens?: number; cache_creation_input_tokens?: number; output_tokens?: number };
}

function parseGrok(stdout: string): GrokResult | undefined {
  try {
    const o = JSON.parse(stdout) as unknown;
    return o && typeof o === "object" ? o : undefined;
  } catch {
    return undefined;
  }
}
