import { mkdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareVersions } from "../../deps/candidates.js";
import { versionOf, which } from "../../util/exec.js";
import type { AgentResult, AgentTask } from "../backend.js";
import { claudeEnv, claudeTools, DENIED, endSession, logStreamEvent, type StreamEvent, tokensUsed } from "../claude-code.js";
import { mcpServerCommand } from "../mcp-config.js";
import { openAgentBox } from "../sandbox.js";
import { limitNotice } from "../usage-limit.js";
import { runAcp } from "./client.js";

/** minimumClaudeCodeVersion of the pinned adapter: older ones do not take its settings. */
export const MIN_CLAUDE = "2.1.327";

const adapter = () => path.join(path.dirname(fileURLToPath(import.meta.resolve("@agentclientprotocol/claude-agent-acp/package.json"))), "dist", "index.js");

async function tooOld(): Promise<string | null> {
  const version = /\d+\.\d+\.\d+/.exec((await versionOf("claude")) ?? "")?.[0];
  if (!version) return "`claude --version` gave no version";
  return compareVersions(version, MIN_CLAUDE) < 0 ? `Claude Code ${version} is too old: it needs ${MIN_CLAUDE} (claude update)` : null;
}

/**
 * An empty directory outside every project, always the same one because Claude Code files its
 * sessions by directory. The adapter reads the settings of the session's directory by itself,
 * whatever `settingSources` says, so that must never be the repository.
 */
function sessionDir(): string {
  const base = process.env.XDG_CACHE_HOME;
  const dir = path.join(base && path.isAbsolute(base) ? base : path.join(os.homedir(), ".cache"), "levi", "acp-session");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/** The same limits as claudeCodeArgs(), as Agent SDK options. The adapter applies them over its own defaults. */
export function claudeMeta(o: { system: string; tools: string[]; maxTurns: number; model?: string }) {
  return {
    systemPrompt: { append: o.system },
    claudeCode: {
      options: {
        // No built-in tools, no settings of the project, no other MCP servers.
        tools: [],
        settingSources: ["user"],
        strictMcpConfig: true,
        allowedTools: o.tools,
        disallowedTools: DENIED,
        allowDangerouslySkipPermissions: false,
        maxTurns: o.maxTurns,
        ...(o.model ? { model: o.model } : {}),
      },
      emitRawSDKMessages: [{ type: "system", subtype: "init" }, { type: "assistant" }, { type: "result" }],
    },
  };
}

/** Claude Code through its ACP adapter, which runs the user's own `claude`. */
export async function runClaudeAcp(task: AgentTask, onPrompt?: () => void): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const { maxTurns, model } = cfg.backends.claudeCode;
  const claude = await which("claude");
  if (!claude) throw new Error("claude is not available: not on PATH");
  const old = await tooOld();
  if (old) throw new Error(old);
  const script = adapter();
  const cwd = sessionDir();
  let used = 0;
  let result: StreamEvent | undefined;
  const box = await openAgentBox(cfg, { login: "claude", file: process.execPath, args: [script], needs: [script, claude] }, mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true, maxTurns }));
  try {
    const timeoutMs = 45 * 60_000;
    const proc = box.open(
      [],
      // The process may outlive the turn's own limit, which ends it properly.
      { cwd, timeoutMs: timeoutMs + 5 * 60_000, keepEnv: claudeEnv(), env: { CLAUDE_CODE_EXECUTABLE: claude } },
      { cwd, access: "hidden" },
    );
    const r = await runAcp({
      name: "claude",
      proc,
      cwd,
      mcp: box.mcp,
      prompt: task.prompt,
      onPrompt,
      resume: task.session?.id ? { id: task.session.id, prompt: task.resumePrompt ?? task.prompt } : undefined,
      // The adapter starts in "auto", where a classifier may approve what is not on the allow-list.
      // In "default" that becomes a permission request, which levi refuses.
      mode: "default",
      // Also in `meta`, but a continued session goes back to the model of the user's own settings.
      model,
      title: `levi ${task.role}`,
      meta: claudeMeta({ system: task.system, tools: claudeTools(task), maxTurns, model }),
      timeoutMs,
      // Claude Code's own messages hold what ACP leaves out: turns, the cost of this run, refused tools.
      raw: {
        method: "_claude/sdkMessage",
        on: (p) => {
          const ev = (p as { message?: StreamEvent } | null)?.message;
          if (typeof ev?.type !== "string") return;
          if (ev.type === "result") result = ev;
          used = tokensUsed(ev) ?? used;
          logStreamEvent(ev);
        },
      },
    }).catch((e: unknown) => e as Error);
    // Claude Code's notice of a spent limit says when it resets; the adapter's error may not.
    const notice = limitNotice(result?.result ?? "");
    if (notice) throw new Error(notice);
    if (r instanceof Error) throw r;
    endSession(task, r.sessionId, result, used);
    return { text: result?.result ?? r.text, backend: "claude-code" };
  } finally {
    box.close();
  }
}
