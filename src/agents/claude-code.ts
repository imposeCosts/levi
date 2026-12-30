import { toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import { which } from "../util/exec.js";
import { acpFirst } from "./acp/first.js";
import type { AgentResult, AgentTask, Backend } from "./backend.js";
import { mcpServerCommand, writeMcpConfig } from "./mcp-config.js";
import { openAgentBox } from "./sandbox.js";
import { limitNotice } from "./usage-limit.js";

// Belt and braces: `--tools ""` already removes every built-in tool.
export const DENIED = ["Bash", "Read", "Grep", "Glob", "LS", "Edit", "Write", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch", "Task", "Agent"];

/**
 * Arguments for `claude -p`. `--setting-sources user` keeps the user's own
 * settings and login but ignores the repo's `.claude/settings*.json`: project
 * settings can define hooks, which run shell commands whatever tools are allowed.
 */
export function claudeCodeArgs(o: { prompt: string; system: string; mcpFile: string; tools: string[]; maxTurns: number; model?: string; resume?: string }): string[] {
  const args = [
    "-p",
    o.prompt,
    // stream-json (needs --verbose) gives one JSON line per message, so the
    // conversation is logged as it happens; the last line is the result.
    "--output-format",
    "stream-json",
    "--verbose",
    "--append-system-prompt",
    o.system,
    "--setting-sources",
    "user",
    "--mcp-config",
    o.mcpFile,
    "--strict-mcp-config",
    "--tools",
    "",
    "--allowedTools",
    o.tools.join(","),
    "--disallowedTools",
    DENIED.join(","),
    "--max-turns",
    String(o.maxTurns),
  ];
  if (o.model) args.push("--model", o.model);
  if (o.resume) args.push("--resume", o.resume);
  return args;
}

/** The role's levi tools, as Claude Code names them. */
export const claudeTools = (task: AgentTask) => toolsFor(task.role, { cfg: task.ctx.cfg }).map((t) => `mcp__levi__${t.name}`);

/** Whatever auth the user's claude already uses. */
export const claudeEnv = () => Object.keys(process.env).filter((k) => k.startsWith("ANTHROPIC_") || k.startsWith("CLAUDE_"));

/** Tokens in the context window after this message. */
export function tokensUsed(ev: StreamEvent): number | undefined {
  const u = ev.type === "assistant" ? ev.message?.usage : undefined;
  return u && (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0) + (u.output_tokens ?? 0);
}

/** Remember the session for the next run, and how much room it has left. */
export function endSession(task: AgentTask, id: string | undefined, result: StreamEvent | null | undefined, used: number): void {
  if (!task.session) return;
  task.session.id = id;
  const window = Math.max(0, ...Object.values(result?.modelUsage ?? {}).map((m) => m.contextWindow ?? 0));
  task.session.contextLeft = window && used ? Math.max(0, Math.floor((1 - used / window) * 100)) : undefined;
}

/**
 * Shells out to the user's own `claude` CLI (their existing login) in
 * non-interactive mode with NO built-in tools (`--tools ""`): every file read,
 * search and edit goes through the levi MCP server for the role, which
 * confines paths to the project and refuses anything inside .git or excluded
 * by .gitignore. Claude Code's own Read would otherwise open any file.
 */
export const claudeCodeBackend: Backend = {
  name: "claude-code",

  async unavailable() {
    return (await which("claude")) ? null : "`claude` not on PATH";
  },

  run: (task) =>
    acpFirst(
      "claude",
      task,
      async (prompted) => (await import("./acp/claude.js")).runClaudeAcp(task, prompted),
      () => runCli(task),
    ),
};

/** `claude -p`, for when ACP cannot be used or `backends.transport` is `cli`. */
async function runCli(task: AgentTask): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const resume = task.session?.id;
  let used = 0;
  let result: StreamEvent | null = null;
  const box = await openAgentBox(cfg, "claude", mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true, maxTurns: cfg.backends.claudeCode.maxTurns }));
  const mcp = writeMcpConfig(task.ctx.workDir, box.mcp);
  try {
    const args = claudeCodeArgs({
      prompt: resume ? (task.resumePrompt ?? task.prompt) : task.prompt,
      resume,
      system: task.system,
      mcpFile: mcp.file,
      tools: claudeTools(task),
      maxTurns: cfg.backends.claudeCode.maxTurns,
      model: cfg.backends.claudeCode.model,
    });
    const r = await box.run(
      args,
      {
        cwd: task.ctx.root,
        timeoutMs: 45 * 60_000,
        keepEnv: claudeEnv(),
        onStdoutLine: (line) => {
          const ev = parseStreamLine(line);
          if (ev) {
            if (ev.type === "result") result = ev;
            used = tokensUsed(ev) ?? used;
            logStreamEvent(ev);
          }
        },
        // Its own tools are off, so it needs no files: the project is reached through levi's tools.
      },
      { cwd: task.ctx.root, access: "hidden", scratch: [mcp.dir] },
    );
    if (!result) {
      // Older claude versions, or a crash before the result line: look for it in the buffered output.
      for (const line of r.stdout.split("\n").reverse()) {
        const ev = parseStreamLine(line);
        if (ev?.type === "result") {
          result = ev;
          break;
        }
      }
    }
    // The session can no longer be resumed (deleted, expired): start a new one with the full prompt.
    if (resume && (!result || (result.is_error && !result.result))) {
      task.session!.id = task.session!.contextLeft = undefined;
      return await runCli(task);
    }
    if (!result) throw new Error(`claude returned no result (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-800)}`);
    if (result.is_error && !result.result) throw new Error(`claude failed: ${result.subtype ?? "error"}`);
    // A spent usage limit arrives as a successful result whose whole text is the notice
    // ("You've hit your 5-hour limit · resets …"): throw it so the router falls back
    // instead of the notice being taken for the agent's answer.
    const notice = limitNotice(result.result ?? "");
    if (notice) throw new Error(notice);
    endSession(task, result.session_id, result, used);
    return { text: result.result ?? "", backend: "claude-code" };
  } finally {
    box.close();
    mcp.cleanup();
  }
}

export interface StreamEvent {
  type: string;
  subtype?: string;
  model?: string;
  session_id?: string;
  modelUsage?: Record<string, { contextWindow?: number }>;
  tools?: unknown[];
  mcp_servers?: Array<{ name: string; status: string }>;
  message?: { content?: Array<{ type: string; text?: string; thinking?: string; name?: string; input?: unknown; is_error?: boolean; content?: unknown }>; usage?: Record<string, number> };
  result?: string;
  is_error?: boolean;
  num_turns?: number;
  total_cost_usd?: number;
  duration_ms?: number;
  stop_reason?: string;
  usage?: Record<string, number>;
  permission_denials?: unknown[];
}

export function parseStreamLine(line: string): StreamEvent | null {
  const i = line.indexOf("{");
  if (i < 0) return null;
  try {
    const v = JSON.parse(line.slice(i)) as StreamEvent;
    return typeof v?.type === "string" ? v : null;
  } catch {
    return null;
  }
}

/** One Claude Code stream-json line → levi events. Tool calls are logged by the MCP server itself. */
export function logStreamEvent(ev: StreamEvent): void {
  if (ev.type === "system" && ev.subtype === "init") {
    emit("agent.init", { model: ev.model, tools: ev.tools?.length ?? 0, mcp_servers: ev.mcp_servers ?? [] });
  } else if (ev.type === "assistant") {
    for (const c of ev.message?.content ?? []) {
      if (c.type === "text" && c.text) emit("agent.text", { text: c.text });
      else if (c.type === "thinking" && c.thinking) emit("agent.thinking", { text: c.thinking });
      else if (c.type === "tool_use") emit("agent.tool_use", { tool: c.name, input: c.input });
    }
  } else if (ev.type === "result") {
    const u = ev.usage ?? {};
    emit("agent.usage", {
      turns: ev.num_turns,
      input_tokens: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0),
      cache_read_tokens: u.cache_read_input_tokens ?? 0,
      output_tokens: u.output_tokens ?? 0,
      cost_usd: ev.total_cost_usd,
      stop_reason: ev.subtype === "success" ? ev.stop_reason : ev.subtype,
      ...(ev.permission_denials?.length ? { permission_denials: ev.permission_denials } : {}),
    });
  }
}
