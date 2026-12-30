import type { BackendName, Config } from "../config/schema.js";
import { type Usage, withAgent } from "../util/events.js";
import type { Role, ToolContext } from "../tools/registry.js";
import { log } from "../util/log.js";
import { asAgent } from "../util/pool.js";
import { agentTarget } from "../util/agent-ui.js";
import { UNLOCKS, withRunContext } from "./context.js";
import { lockedDown, mayEdit, projectView } from "./lockdown.js";
import { dropNestedGit } from "./project-box.js";
import { noSandbox } from "./sandbox.js";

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
  /** Set by levi: the copy of the project that an agent with its own tools sees. */
  view?: string;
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
  antigravity: async () => (await import("./antigravity.js")).antigravityBackend,
  "anthropic-api": async () => (await import("./anthropic-api.js")).anthropicBackend,
  ollama: async () => (await import("./ollama.js")).ollamaBackend,
};

let told = false;
/** An agent keeps its own tools only in a sandbox. Without one it is locked down, whatever the setting. */
async function contained(name: BackendName, task: AgentTask): Promise<AgentTask> {
  if (!UNLOCKS.includes(name) || lockedDown(task)) return task;
  const why = await noSandbox(task.ctx.cfg);
  if (!why) return task;
  if (!told) log.info(`agents only get levi's tools: their own need a sandbox (${why})`);
  told = true;
  const { cfg } = task.ctx;
  return { ...task, ctx: { ...task.ctx, cfg: { ...cfg, agents: { ...cfg.agents, lockdown: true } } } };
}

/** Every agent invocation is one `agent.start` … `agent.end` span in the event log. */
function instrument(b: Backend): Backend {
  return {
    ...b,
    run: async (task) => {
      // Every role's instructions end with the run context (date, location, stack, budget, tool notes).
      const c = await contained(b.name, task);
      const own = UNLOCKS.includes(b.name) && !lockedDown(c);
      const seen = own && b.name !== "cursor" ? projectView(c) : undefined;
      const t = { ...c, view: seen?.view, system: withRunContext(c, b.name) };
      const target = agentTarget(b.name, t.ctx.cfg);
      return asAgent(() =>
        withAgent({ role: t.role, backend: b.name, label: t.label, ...target, root: t.ctx.root, system: t.system, prompt: t.prompt }, async (usage) => {
          const t0 = Date.now();
          const out = await b.run(t);
          return { ...out, model: target.model, usage: { ...usage }, ms: Date.now() - t0 };
        }),
      ).finally(() => {
        seen?.remove();
        // levi runs git here afterwards: a repository the agent made has settings that can start programs.
        if (own && mayEdit(t.role) && t.ctx.root !== t.stateRoot) dropNestedGit(t.ctx.root);
      });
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
