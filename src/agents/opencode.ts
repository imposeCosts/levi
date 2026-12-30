import type { Config } from "../config/schema.js";
import { toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import { which } from "../util/exec.js";
import { log } from "../util/log.js";
import type { AgentResult, AgentTask, Backend } from "./backend.js";
import { lockedDown, mayEdit, mountsFor } from "./lockdown.js";
import { mcpServerCommand } from "./mcp-config.js";
import { classifyFailure } from "./router.js";
import { acpFirst } from "./acp/first.js";
import { runOpencodeAcp } from "./acp/opencode.js";
import { missingKeys, passEnvHint } from "./opencode-keys.js";
import { openAgentBox } from "./sandbox.js";

/**
 * Shells out to the user's own `opencode` CLI (`opencode run`, their own
 * providers and logins) with a config levi writes for the run:
 *
 * - one agent, `levi`, with the role's instructions as its system prompt and
 *   permission rules that deny every tool except the role's levi MCP tools
 *   (`levi_read_file`, `levi_edit_file`, …). opencode's own read, edit,
 *   shell, web and subagent tools are not available, so every file access goes
 *   through levi, which confines paths to the project and refuses .git and
 *   anything .gitignore excludes — the same model as the claude-code backend;
 * - `mcp.use` policies that start only the levi MCP server, so MCP servers
 *   from the user's own opencode config are not connected for levi runs;
 * - the config is passed inline (OPENCODE_CONFIG_CONTENT, which opencode loads
 *   last, so it wins), project config is disabled (a repository's own
 *   opencode.json or .opencode/ plugins could otherwise loosen permissions or
 *   run code), and `--standalone` gives the run a private server instead of the
 *   user's background service.
 *
 * That is the lockdown (`agents.lockdown`). Without it opencode's own defaults and the user's
 * settings decide about its own tools, and what it would ask is refused.
 */
export const opencodeBackend: Backend = {
  name: "opencode",

  async unavailable(cfg) {
    if (!(await which("opencode"))) return "`opencode` not on PATH";
    const keys = missingKeys(cfg);
    return keys.length ? `installed, but its login would fail. ${passEnvHint(cfg, keys)}` : null;
  },

  run: (task) =>
    acpFirst(
      "opencode",
      task,
      (prompted) => runOpencodeAcp(task, prompted),
      () => runCli(task),
    ),
};

/** `opencode run`, for when ACP cannot be used or `backends.transport` is `cli`. */
async function runCli(task: AgentTask): Promise<AgentResult> {
  const { cfg } = task.ctx;
  const oc = cfg.backends.opencode;
  const box = await openAgentBox(cfg, "opencode", mcpServerCommand(task.role, task.ctx.root, task.stateRoot, { all: true, maxTurns: oc.maxSteps }), lockedDown(task));
  const config = opencodeConfig(task.role, task.system, box.mcp, oc.maxSteps, cfg, lockedDown(task));
  const args = ["run", "--standalone", "--format", "json", "--agent", "levi", "--archived", "--title", `levi ${task.role}`];
  if (oc.model) args.push("--model", oc.model);
  args.push(task.prompt);

  const st = newStreamState();
  const r = await box
    .run(
      args,
      {
        cwd: task.ctx.root,
        timeoutMs: 45 * 60_000,
        keepEnv: [...Object.keys(process.env).filter((k) => k.startsWith("OPENCODE_")), ...oc.passEnv],
        env: { OPENCODE_CONFIG_CONTENT: JSON.stringify(config), OPENCODE_DISABLE_PROJECT_CONFIG: "1" },
        onStdoutLine: (line) => handleOpencodeLine(line, st),
      },
      mountsFor(task, task.ctx.root),
    )
    .finally(() => box.close());
  if (!st.seen) for (const line of r.stdout.split("\n")) handleOpencodeLine(line, st);
  emitUsage(st);
  const text = finalText(st);
  const failed = (why: string) => new Error(classifyFailure(why) === "auth" ? `${why}\n${passEnvHint(cfg)}` : why);
  if (st.error) {
    const kind = classifyFailure(st.error);
    // A rate limit or a login failure means the run never finished: text emitted
    // before it is not an answer. Anything else only counts when there is no text.
    if (!text || kind === "rate_limit" || kind === "auth") throw failed(`opencode failed: ${st.error}`);
  }
  if (!text && r.exitCode !== 0) throw failed(`opencode run failed (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-800)}`);
  return { text, backend: "opencode" };
}

export function opencodeConfig(role: Parameters<typeof toolsFor>[0], system: string, mcp: { command: string; args: string[] }, maxSteps: number, cfg?: Config, locked = true) {
  const tools = toolsFor(role, { cfg }).map((t) => `levi_${t.name}`);
  // Nobody is there to answer a question, and a role that only reads gets no tool to edit.
  const denied = locked ? ["*"] : ["question", ...(mayEdit(role) ? [] : ["edit"])];
  return {
    $schema: "https://opencode.ai/config.json",
    mcp: { servers: { levi: { type: "local", command: [mcp.command, ...mcp.args], codemode: false } } },
    // Last matching rule wins.
    policies: [
      { action: "mcp.use", resource: "*", effect: "deny" },
      { action: "mcp.use", resource: "levi", effect: "allow" },
      ...(locked ? [{ action: "websearch.use", resource: "*", effect: "deny" }] : []),
    ],
    agents: {
      levi: {
        mode: "primary",
        description: `levi ${role} agent`,
        system,
        steps: maxSteps,
        permissions: [...denied.map((action) => ({ action, resource: "*", effect: "deny" })), ...tools.map((t) => ({ action: t, resource: "*", effect: "allow" }))],
      },
    },
  };
}

// ---------------------------------------------------------------------------
// `--format json` stream: step_start, text, tool_use, step_finish, error
// ---------------------------------------------------------------------------

interface StreamState {
  seen: boolean;
  steps: string[][];
  turns: number;
  input: number;
  output: number;
  cacheRead: number;
  cost: number;
  costSeen: boolean;
  error?: string;
  model?: string;
}

export const newStreamState = (): StreamState => ({ seen: false, steps: [[]], turns: 0, input: 0, output: 0, cacheRead: 0, cost: 0, costSeen: false });

interface OcEvent {
  type?: string;
  part?: {
    type?: string;
    text?: string;
    tool?: string;
    state?: { status?: string; input?: unknown; output?: unknown; error?: unknown };
    tokens?: { input?: number; output?: number; reasoning?: number; cache?: { read?: number; write?: number } };
    cost?: number;
    reason?: string;
  };
  error?: { type?: string; message?: string; data?: { message?: string } };
}

export function handleOpencodeLine(line: string, st: StreamState): void {
  const s = line.trim();
  if (!s.startsWith("{")) return;
  let e: OcEvent;
  try {
    e = JSON.parse(s) as OcEvent;
  } catch {
    return;
  }
  st.seen = true;
  const p = e.part ?? {};
  switch (e.type) {
    case "step_start":
      if (st.steps.at(-1)!.length) st.steps.push([]);
      break;
    case "text":
      if (p.text) {
        st.steps.at(-1)!.push(p.text);
        emit("agent.text", { text: p.text });
      }
      break;
    case "reasoning":
      if (p.text) emit("agent.thinking", { text: p.text });
      break;
    case "tool_use":
      emit("agent.tool_use", { tool: p.tool, input: p.state?.input, status: p.state?.status });
      break;
    case "step_finish": {
      st.turns++;
      const t = p.tokens ?? {};
      st.input += (t.input ?? 0) + (t.cache?.write ?? 0);
      st.output += (t.output ?? 0) + (t.reasoning ?? 0);
      st.cacheRead += t.cache?.read ?? 0;
      if (typeof p.cost === "number") {
        st.cost += p.cost;
        st.costSeen = true;
      }
      break;
    }
    case "error":
      st.error = e.error?.data?.message ?? e.error?.message ?? e.error?.type ?? "unknown error";
      log.debug(`opencode error event: ${st.error}`);
      break;
  }
}

function emitUsage(st: StreamState): void {
  if (!st.turns) return;
  emit("agent.usage", {
    turns: st.turns,
    input_tokens: st.input,
    cache_read_tokens: st.cacheRead,
    output_tokens: st.output,
    // Free and local models report 0; only show a cost when there is one.
    ...(st.costSeen && st.cost > 0 ? { cost_usd: st.cost } : {}),
  });
}

/** The answer is the text of the last step that wrote any (earlier steps are thinking aloud between tool calls). */
export function finalText(st: StreamState): string {
  for (let i = st.steps.length - 1; i >= 0; i--) if (st.steps[i]!.length) return st.steps[i]!.join("\n").trim();
  return "";
}
