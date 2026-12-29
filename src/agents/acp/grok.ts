import type { AgentResult, AgentTask } from "../backend.js";
import { grokArgs, grokBox, grokEnv, grokHome, grokPrompt } from "../grok.js";
import { runAcp } from "./client.js";
import type { TurnUsage } from "./events.js";
import { sessionDir } from "./session-dir.js";

/** Grok reports usage in its own field. Its input includes what came from the cache. */
export function grokUsage(meta: unknown): TurnUsage | undefined {
  const u = (meta as { usage?: Record<string, unknown> } | null | undefined)?.usage;
  if (!u) return undefined;
  const n = (k: string) => (typeof u[k] === "number" ? u[k] : 0);
  const cached = n("cachedReadTokens");
  return {
    inputTokens: Math.max(0, n("inputTokens") - cached),
    cachedReadTokens: cached,
    outputTokens: n("outputTokens"),
    ...(typeof u.numTurns === "number" ? { turns: u.numTurns } : {}),
    // 1 USD is 10^10 ticks. A partial cost would look like the whole one.
    ...(n("costUsdTicks") && !u.costIsPartial ? { costUsd: n("costUsdTicks") / 1e10 } : {}),
  };
}

/** `grok agent stdio`: Grok speaks ACP itself. */
export async function runGrokAcp(task: AgentTask, onPrompt?: () => void): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const cwd = sessionDir();
  const box = await grokBox(task);
  const home = grokHome(task.ctx.workDir, cwd, box.mcp);
  try {
    const timeoutMs = 45 * 60_000;
    // The process may outlive the turn's own limit, which ends it properly.
    const proc = box.open(grokArgs(home), { cwd, timeoutMs: timeoutMs + 5 * 60_000, keepEnv: grokEnv(cfg), env: home.env }, home.mounts);
    const r = await runAcp({
      name: "grok",
      proc,
      cwd,
      prompt: grokPrompt(task),
      onPrompt,
      model: cfg.backends.grok.model,
      timeoutMs,
      ready: {
        method: "_x.ai/mcp/server_status",
        when: (p) => {
          const s = p as { name?: unknown; status?: unknown } | null;
          return s?.name === "levi" && s.status === "ready";
        },
      },
      usage: (x) => grokUsage(x._meta),
    });
    return { text: r.text, backend: "grok" };
  } finally {
    box.close();
    home.remove();
  }
}
