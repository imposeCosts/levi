import path from "node:path";
import { fileURLToPath } from "node:url";
import { which } from "../../util/exec.js";
import type { AgentResult, AgentTask } from "../backend.js";
import { codexConfig, codexEnv, codexPrompt, codexRun, deleteCodexSession } from "../codex.js";
import { mountsFor } from "../lockdown.js";
import { mcpServerCommand } from "../mcp-config.js";
import { openAgentBox } from "../sandbox.js";
import { runAcp } from "./client.js";

const adapter = () => path.join(path.dirname(fileURLToPath(import.meta.resolve("@agentclientprotocol/codex-acp/package.json"))), "dist", "index.js");

/** Codex through its ACP adapter, which runs the user's own `codex`. */
export async function runCodexAcp(task: AgentTask, onPrompt?: () => void): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const codex = await which("codex");
  if (!codex) throw new Error("codex is not available: not on PATH");
  const script = adapter();
  const { locked, cwd, sandbox, others } = await codexRun(task);
  const box = await openAgentBox(
    cfg,
    { login: "codex", file: process.execPath, args: [script], needs: [script, codex] },
    mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true }),
    locked,
  );
  try {
    const timeoutMs = 45 * 60_000;
    const proc = box.open(
      [],
      {
        cwd,
        // The process may outlive the turn's own limit, which ends it properly.
        timeoutMs: timeoutMs + 5 * 60_000,
        keepEnv: codexEnv(),
        // levi's MCP server is in the config, where its tools can be approved beforehand.
        env: { CODEX_PATH: codex, CODEX_CONFIG: JSON.stringify(codexConfig(box.mcp, others, locked)), INITIAL_AGENT_MODE: sandbox, NO_BROWSER: "1" },
      },
      mountsFor(task, cwd),
    );
    const r = await runAcp({
      name: "codex",
      proc,
      cwd,
      prompt: codexPrompt(task),
      onPrompt,
      mode: sandbox,
      model: cfg.backends.codex.model,
      title: `levi ${task.role}`,
      onGone: (id) => deleteCodexSession(id, cwd),
      timeoutMs,
    });
    return { text: r.text, backend: "codex" };
  } finally {
    box.close();
  }
}
