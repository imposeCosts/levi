import type { BackendName, Config } from "../config/schema.js";
import { type Usage, withAgent } from "../util/events.js";
import type { Role, ToolContext } from "../tools/registry.js";
import { log } from "../util/log.js";
import { asAgent } from "../util/pool.js";
import { agentTarget } from "../util/agent-ui.js";
import { withRunContext } from "./context.js";

export interface AgentTask {
  role: Role;
  /** Role instructions. */
  system: string;
  /** The task itself. */
  prompt: string;
  /** Tool context; ctx.root is the directory the agent works in. */
  ctx: ToolContext;
  /** Repo root holding .levi/ (differs from ctx.root when working in a worktree). */
  stateRoot: string;
  /** Short description for logs, e.g. the finding being fixed. */
  label?: string;
  /** Keep one agent session across runs. Backends that can resume set the id; others ignore it. */
  session?: AgentSession;
  /** Sent instead of `prompt` when the session is resumed and already holds the rest. */
  resumePrompt?: string;
}

export interface AgentSession {
  id?: string;
  /** Percent of the model's context window still free, when the backend reports it. */
  contextLeft?: number;
}

export interface AgentResult {
  text: string;
  backend: BackendName;
  /** Added by levi to every run: the model asked for (undefined: the program's default), and what it took. */
  model?: string;
  usage?: Usage;
  ms?: number;
}

export interface Backend {
  name: BackendName;
  /** null when usable, otherwise why not. */
  unavailable(cfg: Config): Promise<string | null>;
  run(task: AgentTask): Promise<AgentResult>;
}

const loaders: Record<BackendName, () => Promise<Backend>> = {
  "claude-code": async () => (await import("./claude-code.js")).claudeCodeBackend,
  codex: async () => (await import("./codex.js")).codexBackend,
  opencode: async () => (await import("./opencode.js")).opencodeBackend,
  cursor: async () => (await import("./cursor.js")).cursorBackend,
  grok: async () => (await import("./grok.js")).grokBackend,
  "anthropic-api": async () => (await import("./anthropic-api.js")).anthropicBackend,
  ollama: async () => (await import("./ollama.js")).ollamaBackend,
};

/** Every agent invocation is one `agent.start` … `agent.end` span in the event log. */
function instrument(b: Backend): Backend {
  return {
    ...b,
    run: (task) => {
      // Every role's instructions end with the run context (date, location, stack, budget, tool notes).
      const t = { ...task, system: withRunContext(task, b.name) };
      const target = agentTarget(b.name, t.ctx.cfg);
      return asAgent(() => withAgent(
        { role: t.role, backend: b.name, label: t.label, ...target, root: t.ctx.root, system: t.system, prompt: t.prompt },
        async (usage) => {
          const t0 = Date.now();
          const out = await b.run(t);
          return { ...out, model: target.model, usage: { ...usage }, ms: Date.now() - t0 };
        },
      ));
    },
  };
}

const testDoubles = new Map<BackendName, Backend>();
/** Tests only: answer for `name` with a scripted backend instead of the real CLI or API. */
export function setTestBackend(name: BackendName, b: Backend | null): void {
  if (b) testDoubles.set(name, b);
  else testDoubles.delete(name);
}

export async function getBackend(name: BackendName): Promise<Backend> {
  return instrument(testDoubles.get(name) ?? (await loaders[name]()));
}

/** The --backend override, or the first available backend in config order. */
export async function selectBackend(cfg: Config, override?: BackendName): Promise<Backend> {
  if (override) {
    const b = await getBackend(override);
    const why = await b.unavailable(cfg);
    if (why) throw new Error(`backend ${override} is not available: ${why}`);
    return b;
  }
  const reasons: string[] = [];
  for (const name of cfg.backends.order) {
    const b = await getBackend(name);
    const why = await b.unavailable(cfg);
    if (!why) {
      log.debug(`using backend ${name}`);
      return b;
    }
    reasons.push(`${name}: ${why}`);
  }
  throw new Error(`no agent backend available:\n  ${reasons.join("\n  ")}`);
}
