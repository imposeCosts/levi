import { compareVersions } from "../deps/candidates.js";
import { emit } from "../util/events.js";
import { run, versionOf, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { acpFirst } from "./acp/first.js";
import { sessionDir } from "./acp/session-dir.js";
import type { AgentResult, AgentTask, Backend } from "./backend.js";
import { lockedDown, mayEdit, mountsFor } from "./lockdown.js";
import { mcpServerCommand } from "./mcp-config.js";
import { type McpCommand, openAgentBox } from "./sandbox.js";
import { limitNotice } from "./usage-limit.js";

/** The oldest version these limits were checked with. An older one may not know a switch, and would keep that tool. */
export const MIN_CODEX = "0.178.0";

/** Codex's own tools: running commands, looking at files, the web, other agents, and what starts programs of the user's. */
const OFF = ["shell_tool", "unified_exec", "view_image", "apps", "browser_use", "computer_use", "goals", "image_generation", "multi_agent", "plugins", "tool_suggest", "hooks", "sleep_tool"];

/** Codex reads the key from the environment when there is no login. */
export const codexEnv = () => Object.keys(process.env).filter((k) => k.startsWith("OPENAI_") || k.startsWith("CODEX_"));

/** Role instructions go first: `codex exec` has no separate system prompt. */
export const codexPrompt = (task: AgentTask) => `${task.system}\n\n---\n\n${task.prompt}`;

/** The user's own MCP servers. Codex has no switch for all of them, so each is switched off by name. */
export async function otherMcpServers(cwd: string): Promise<string[]> {
  const r = await run("codex", ["mcp", "list", "--json"], { cwd, timeoutMs: 30_000, keepEnv: codexEnv() });
  let list: unknown;
  try {
    list = JSON.parse(r.stdout);
  } catch {
    /* handled below */
  }
  if (r.exitCode !== 0 || !Array.isArray(list)) throw new Error(`codex is not available: levi could not list its MCP servers to switch them off: ${(r.stderr || r.stdout).slice(-300)}`);
  const names = list.map((s) => String((s as { name?: unknown } | null)?.name)).filter((n) => n !== "levi");
  const odd = names.find((n) => !/^[\w-]+$/.test(n));
  if (odd !== undefined) throw new Error(`codex is not available: levi cannot switch off your MCP server ${JSON.stringify(odd.slice(0, 60))}`);
  return names;
}

/** Over ACP a session can only be archived, and the archive keeps everything Codex was shown. This removes levi's own. */
export async function deleteCodexSession(id: string, cwd: string): Promise<void> {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) return;
  const r = await run("codex", ["delete", "--force", id], { cwd, timeoutMs: 30_000, keepEnv: codexEnv() });
  if (r.exitCode !== 0) log.debug(`codex: session not deleted: ${(r.stderr || r.stdout).slice(-300)}`);
}

/**
 * Codex settings for one run, over the user's own: none of its tools, and only levi's MCP server.
 * That server decides per role what may be read or changed, so its tools need no approval.
 * Without the lockdown it keeps its tools, in Codex's own sandbox; the
 * hooks and instructions of the repository stay out.
 */
export function codexConfig(mcp: McpCommand, others: string[], locked = true) {
  return {
    approval_policy: "never",
    ...(locked ? { web_search: "disabled", features: Object.fromEntries(OFF.map((f) => [f, false])) } : { features: { hooks: false }, project_doc_max_bytes: 0 }),
    mcp_servers: {
      ...Object.fromEntries(others.map((n) => [n, { enabled: false }])),
      levi: { enabled: true, command: mcp.command, args: mcp.args, default_tools_approval_mode: "approve" },
    },
  };
}

/** Where the run happens, what it may write there, and the settings for it. */
export async function codexRun(task: AgentTask) {
  const locked = lockedDown(task);
  const cwd = locked ? sessionDir() : task.ctx.root;
  return {
    locked,
    cwd,
    sandbox: !locked && mayEdit(task.role) ? "workspace-write" : "read-only", // Without the lockdown its settings are shown without them.
    others: locked ? await otherMcpServers(cwd) : [],
  };
}

/** Settings as `-c a.b=value`. JSON strings, booleans and lists of strings are valid TOML. */
export function configFlags(o: object, prefix = ""): string[] {
  return Object.entries(o).flatMap(([k, v]) => (v && typeof v === "object" && !Array.isArray(v) ? configFlags(v, `${prefix}${k}.`) : ["-c", `${prefix}${k}=${JSON.stringify(v)}`]));
}

/**
 * The user's own Codex, with none of its own tools: every file access goes through the levi MCP
 * server for the role, as with Claude Code. It runs in an empty directory, so the repository's
 * `.codex/` and `AGENTS.md` are not read, and in Codex's read-only sandbox as a second layer.
 * That is the lockdown (`agents.lockdown`); without it, it works in the project with its own tools.
 */
export const codexBackend: Backend = {
  name: "codex",

  async unavailable() {
    if (!(await which("codex"))) return "`codex` not on PATH";
    const version = /\d+\.\d+\.\d+/.exec((await versionOf("codex")) ?? "")?.[0];
    if (!version) return "`codex --version` gave no version";
    return compareVersions(version, MIN_CODEX) < 0 ? `Codex ${version} is too old: levi needs ${MIN_CODEX} to switch off its own tools (npm i -g @openai/codex)` : null;
  },

  run: (task) =>
    acpFirst(
      "codex",
      task,
      async (prompted) => (await import("./acp/codex.js")).runCodexAcp(task, prompted),
      () => runCli(task),
    ),
};

/** `codex exec`, for when ACP cannot be used or `backends.transport` is `cli`. */
async function runCli(task: AgentTask): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const { locked, cwd, sandbox, others } = await codexRun(task);
  const box = await openAgentBox(cfg, "codex", mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true }), locked);
  try {
    const args = ["exec", "--json", "--ephemeral", "--sandbox", sandbox, "--skip-git-repo-check", "--cd", cwd, ...configFlags(codexConfig(box.mcp, others, locked))];
    if (cfg.backends.codex.model) args.push("--model", cfg.backends.codex.model);
    const st: CodexState = { text: "" };
    const r = await box.run([...args, "-"], { cwd, timeoutMs: 45 * 60_000, keepEnv: codexEnv(), input: codexPrompt(task), onStdoutLine: (l) => handleCodexLine(l, st) }, mountsFor(task, cwd));
    const text = st.text.trim();
    const notice = limitNotice(text);
    if (notice) throw new Error(notice);
    if (st.error) throw new Error(`codex exec failed: ${st.error}`);
    if (!text && r.exitCode !== 0) throw new Error(`codex exec failed (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-800)}`);
    return { text, backend: "codex" };
  } finally {
    box.close();
  }
}

export interface CodexState {
  /** Its last message, which is the answer. */
  text: string;
  error?: string;
}

interface CodexEvent {
  type?: string;
  message?: string;
  error?: { message?: string };
  item?: { type?: string; text?: string; server?: string; tool?: string; arguments?: unknown };
  usage?: { input_tokens?: number; cached_input_tokens?: number; output_tokens?: number };
}

/** One line of `codex exec --json`. */
export function handleCodexLine(line: string, st: CodexState): void {
  if (!line.trim().startsWith("{")) return;
  let e: CodexEvent;
  try {
    e = JSON.parse(line) as CodexEvent;
  } catch {
    return;
  }
  const { item } = e;
  if (e.type === "item.started" && item?.type === "mcp_tool_call") emit("agent.tool_use", { tool: `${item.server}: ${item.tool}`, input: item.arguments });
  else if (e.type === "item.completed" && item?.text) {
    if (item.type === "agent_message") {
      st.text = item.text;
      emit("agent.text", { text: item.text });
    } else if (item.type === "reasoning") emit("agent.thinking", { text: item.text });
  } else if (e.type === "turn.failed") st.error = e.error?.message ?? "unknown error";
  else if (e.type === "turn.completed" && e.usage) {
    const cached = e.usage.cached_input_tokens ?? 0;
    // Codex counts cached tokens as part of the input.
    emit("agent.usage", { input_tokens: Math.max(0, (e.usage.input_tokens ?? 0) - cached), cache_read_tokens: cached, output_tokens: e.usage.output_tokens ?? 0 });
  }
}
