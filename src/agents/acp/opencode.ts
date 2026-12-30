import { randomUUID } from "node:crypto";
import { existsSync, rmSync } from "node:fs";
import path from "node:path";
import type { AgentResult, AgentTask } from "../backend.js";
import { lockedDown, mountsFor } from "../lockdown.js";
import { mcpServerCommand } from "../mcp-config.js";
import { opencodeConfig } from "../opencode.js";
import { passEnvHint } from "../opencode-keys.js";
import { classifyFailure } from "../router.js";
import { openAgentBox } from "../sandbox.js";
import { runAcp } from "./client.js";

/**
 * `opencode acp`, with the same inline config as `opencode run`. It serves the session in its own
 * process, so that config applies and the user's background service is not involved.
 */
export async function runOpencodeAcp(task: AgentTask, onPrompt?: () => void): Promise<AgentResult> {
  const { cfg, root } = task.ctx;
  const oc = cfg.backends.opencode;
  const ready = path.join(task.ctx.workDir, `ready-${randomUUID()}`);
  const box = await openAgentBox(cfg, "opencode", mcpServerCommand(task.role, root, task.stateRoot, { all: true, maxTurns: oc.maxSteps, ready }), lockedDown(task));
  try {
    const base = opencodeConfig(task.role, task.system, box.mcp, oc.maxSteps, cfg, lockedDown(task));
    // It would ask a model, possibly another one, for a title. `opencode run` takes --title instead.
    const config = { ...base, agents: { ...base.agents, title: { disabled: true } } };
    const timeoutMs = 45 * 60_000;
    const proc = box.open(
      ["acp"],
      {
        cwd: root,
        // The process may outlive the turn's own limit, which ends it properly.
        timeoutMs: timeoutMs + 5 * 60_000,
        keepEnv: [...Object.keys(process.env).filter((k) => k.startsWith("OPENCODE_")), ...oc.passEnv],
        env: { OPENCODE_CONFIG_CONTENT: JSON.stringify(config), OPENCODE_DISABLE_PROJECT_CONFIG: "1" },
      },
      mountsFor(task, root),
    );
    // levi's MCP server is in the config, where the policies name it.
    // opencode takes a prompt before that server has started, and then the model has none of its tools.
    const r = await runAcp({ name: "opencode", ready: { poll: () => existsSync(ready) }, proc, cwd: root, prompt: task.prompt, onPrompt, mode: "levi", model: oc.model, discard: true, timeoutMs });
    return { text: r.text, backend: "opencode" };
  } catch (e) {
    const why = (e as Error).message;
    throw classifyFailure(why) === "auth" ? new Error(`${why}\n${passEnvHint(cfg)}`, { cause: e }) : e;
  } finally {
    box.close();
    rmSync(ready, { force: true });
  }
}
