import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareVersions } from "../../deps/candidates.js";
import { versionOf, which } from "../../util/exec.js";
import type { AgentResult, AgentTask } from "../backend.js";
import { claudeEnv, claudeTools, deniedTools, endSession, logStreamEvent, type StreamEvent, tokensUsed } from "../claude-code.js";
import { lockedDown, mayEdit, mountsFor } from "../lockdown.js";
import { mcpServerCommand } from "../mcp-config.js";
import { openAgentBox } from "../sandbox.js";
import { limitNotice } from "../usage-limit.js";
import { runAcp } from "./client.js";
import { claudeSessions, sessionDir } from "./session-dir.js";

/** minimumClaudeCodeVersion of the pinned adapter: older ones do not take its settings. */
export const MIN_CLAUDE = "2.1.327";

const adapter = () => path.join(path.dirname(fileURLToPath(import.meta.resolve("@agentclientprotocol/claude-agent-acp/package.json"))), "dist", "index.js");

async function tooOld(): Promise<string | null> {
  const version = /\d+\.\d+\.\d+/.exec((await versionOf("claude")) ?? "")?.[0];
  if (!version) return "`claude --version` gave no version";
  return compareVersions(version, MIN_CLAUDE) < 0 ? `Claude Code ${version} is too old: it needs ${MIN_CLAUDE} (claude update)` : null;
}

/** The same limits as claudeCodeArgs(), as Agent SDK options. The adapter applies them over its own defaults. */
export function claudeMeta(o: { system: string; tools: string[]; maxTurns: number; model?: string; locked: boolean; edits: boolean }) {
  return {
    systemPrompt: { append: o.system },
    claudeCode: {
      options: {
        // Never the settings of the project or other MCP servers. With the lockdown no built-in tools either.
        settingSources: ["user"],
        strictMcpConfig: true,
        ...(o.locked ? { tools: [] } : {}),
        allowedTools: o.tools,
        disallowedTools: deniedTools(o.locked, o.edits),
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
  const locked = lockedDown(task);
  const edits = mayEdit(task.role);
  // Its own tools work in its working directory.
  const cwd = locked ? sessionDir() : task.ctx.root;
  let used = 0;
  let result: StreamEvent | undefined;
  const box = await openAgentBox(
    cfg,
    { login: "claude", file: process.execPath, args: [script], needs: [script, claude] },
    mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true, maxTurns }),
    locked,
  );
  try {
    const timeoutMs = 45 * 60_000;
    const proc = box.open(
      [],
      // The process may outlive the turn's own limit, which ends it properly.
      { cwd, timeoutMs: timeoutMs + 5 * 60_000, keepEnv: claudeEnv(), env: { CLAUDE_CODE_EXECUTABLE: claude } },
      { ...mountsFor(task, cwd), swap: locked ? [] : [claudeSessions()] },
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
      // In "default" that becomes a permission request, which levi refuses. "acceptEdits" allows edits in the working directory.
      mode: !locked && edits ? "acceptEdits" : "default",
      // Also in `meta`, but a continued session goes back to the model of the user's own settings.
      model,
      title: `levi ${task.role}`,
      meta: claudeMeta({ system: task.system, tools: claudeTools(task), maxTurns, model, locked, edits }),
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
