import { antigravityBox, antigravityEnv, antigravityHome, antigravityPrompt, checkProfile, loginHint } from "../antigravity.js";
import type { AgentResult, AgentTask } from "../backend.js";
import { runAcp } from "./client.js";
import type { TurnUsage } from "./events.js";
import { sessionDir } from "./session-dir.js";

/** Its output tokens already include the thinking, which it also reports apart. */
export function antigravityUsage(u: TurnUsage | null | undefined): TurnUsage | undefined {
  return u ? { ...u, thoughtTokens: 0 } : undefined;
}

/** `agy acp`: Antigravity speaks ACP itself. */
export async function runAntigravityAcp(task: AgentTask, onPrompt?: () => void): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const cwd = sessionDir();
  const box = await antigravityBox(task);
  const home = antigravityHome(task.ctx.workDir, cwd, box.mcp, task.role, cfg);
  try {
    await checkProfile(box, home, cfg);
    const timeoutMs = 45 * 60_000;
    // The process may outlive the turn's own limit, which ends it properly.
    const proc = box.open(["acp", "--agent", "levi", "--disable-telemetry"], { cwd, timeoutMs: timeoutMs + 5 * 60_000, keepEnv: antigravityEnv(cfg), env: home.env }, home.mounts);
    const r = await runAcp({
      name: "antigravity",
      proc,
      cwd,
      prompt: antigravityPrompt(task),
      onPrompt,
      // The other modes approve edits, or more, by themselves.
      mode: "default",
      model: cfg.backends.antigravity.model,
      timeoutMs,
      ready: { poll: home.ready },
      usage: (x) => antigravityUsage((x as { usage?: TurnUsage | null }).usage),
    });
    return { text: r.text, backend: "antigravity" };
  } catch (e) {
    throw loginHint(e);
  } finally {
    box.close();
    home.remove();
  }
}
