import type { BackendName, Config } from "../config/schema.js";
import { changedFiles } from "../git/worktree.js";
import type { Role } from "../tools/registry.js";
import { agentBadge, agentTarget } from "../util/agent-ui.js";
import { log } from "../util/log.js";
import type { Level } from "./difficulty.js";
import { type AgentTask, type Backend, getBackend } from "./backend.js";

/**
 * levi picks the agent per task. Deep roles need the strongest model it has; light roles run
 * often (a vote per finding, a review per package) and do well with a cheaper or local one.
 */
export type Tier = "deep" | "light";

export const ROLE_TIER: Record<Role, Tier> = {
  fix: "deep",
  review: "deep",
  "threat-model": "deep",
  plan: "deep",
  upgrade: "deep",
  chat: "deep",
  verify: "light",
  deps: "light",
  test: "light",
  malware: "deep",
  pipeline: "deep",
  hunt: "deep",
  browser: "deep",
  attack: "deep",
  tooling: "light",
  reachability: "light",
};

/** Roles that edit files: a fallback may only start before any edit was made. */
const EDITING = new Set<Role>(["fix", "test", "attack", "upgrade"]);

/** Per-backend config key holding its model settings. */
const MODEL_KEY: Partial<Record<BackendName, "claudeCode" | "anthropic" | "codex" | "opencode" | "cursor" | "grok" | "antigravity">> = {
  "claude-code": "claudeCode",
  "anthropic-api": "anthropic",
  codex: "codex",
  opencode: "opencode",
  cursor: "cursor",
  grok: "grok",
  antigravity: "antigravity",
};

const isLocal = (name: BackendName, cfg: Config) => agentTarget(name, cfg).local;

/** The order levi tries backends for a tier (before availability). */
export function tierOrder(tier: Tier, cfg: Config): BackendName[] {
  const deep = cfg.agents.deep ?? cfg.backends.order;
  if (tier === "deep") return [...new Set(deep)];
  if (cfg.agents.light) return [...new Set(cfg.agents.light)];
  if (!cfg.agents.preferLocal) return [...new Set(deep)];
  const local = deep.filter((b) => isLocal(b, cfg));
  return [...new Set([...local, ...deep])];
}

/** The order for one role: a pinned backend first, then its tier. */
export function roleOrder(role: Role, cfg: Config): BackendName[] {
  const pinned = cfg.agents.roles[role] as BackendName | undefined;
  const order = cfg.agents.mode === "single" ? [...new Set(cfg.backends.order)] : tierOrder(ROLE_TIER[role], cfg);
  return pinned ? [pinned, ...order.filter((b) => b !== pinned)] : order;
}

/** The config a light role runs with on this backend: its lightModel in place of its model. */
export function withLightModel(name: BackendName, cfg: Config): Config {
  const key = MODEL_KEY[name];
  if (!key) return cfg;
  const light = (cfg.backends[key] as { lightModel?: string }).lightModel;
  if (!light) return cfg;
  return { ...cfg, backends: { ...cfg.backends, [key]: { ...cfg.backends[key], model: light } } };
}

export type FailureKind = "rate_limit" | "auth" | "unavailable" | "other";

/** Whether an error is worth trying another backend for. */
export function classifyFailure(message: string): FailureKind {
  const m = message.toLowerCase();
  // The wording of every backend's spent limits: claude ("You've hit your 5-hour
  // limit · resets …", "Server is temporarily limiting requests"), codex ("out of
  // credits", "spend cap", "at capacity"), cursor ("usage limit reached"),
  // opencode (provider.rate-limit / .quota / .free-limit events) and the APIs (429/529).
  if (
    /rate.?limit|free.?limit|\b429\b|\b529\b|too many requests|overloaded|at capacity|quota|usage limit|(?:5-hour|session|weekly|opus|sonnet)[\s-]?limit|hit\b.{0,60}\blimit\b|out of (?:credits|usage|tokens)|spend cap|credit balance|billing|insufficient.?funds|exceeded your|temporarily limiting requests/.test(
      m,
    )
  )
    return "rate_limit";
  if (/\b401\b|\b403\b|unauthori[sz]ed|not (?:logged in|authenticated)|unauthenticated|log ?in required|please log ?in|invalid api key|authentication|api key/.test(m)) return "auth";
  if (/enoent|not installed|command not found|econnrefused|enotfound|connection refused|is not available|unavailable|timed? ?out|etimedout|socket hang up/.test(m)) return "unavailable";
  return "other";
}

// Availability checks spawn processes or hit endpoints: once per backend per run.
const availability = new Map<BackendName, Promise<string | null>>();
async function unavailable(name: BackendName, cfg: Config): Promise<string | null> {
  let p = availability.get(name);
  if (!p) {
    p = getBackend(name).then((b) => b.unavailable(cfg));
    availability.set(name, p);
  }
  return p;
}
/** For tests: forget cached availability. */
export function resetAvailability(): void {
  availability.clear();
}

/** Available backends for a role, in the order levi would use them. */
export async function candidates(role: Role, cfg: Config): Promise<BackendName[]> {
  const out: BackendName[] = [];
  for (const name of roleOrder(role, cfg)) if (!(await unavailable(name, cfg))) out.push(name);
  return out;
}

export interface RouteOptions {
  /** -b: this backend for everything, no fallback. */
  override?: BackendName;
  /** Prefer a backend other than these (e.g. the blind reviewer avoids the fixer's). */
  avoid?: BackendName[];
}

/** One backend for this role, with fallback to the next available one. Throws when there is none. */
export async function backendFor(role: Role, cfg: Config, o: RouteOptions = {}): Promise<Backend> {
  if (o.override) {
    const b = await getBackend(o.override);
    const why = await b.unavailable(cfg);
    if (why) throw new Error(`backend ${o.override} is not available: ${why}`);
    return b;
  }
  let list = await candidates(role, cfg);
  if (list.length === 0) {
    const reasons = await Promise.all(roleOrder(role, cfg).map(async (n) => `${n}: ${await unavailable(n, cfg)}`));
    throw new Error(`no agent backend available:\n  ${reasons.join("\n  ")}`);
  }
  if (o.avoid?.length) {
    const other = list.filter((b) => !o.avoid!.includes(b));
    if (other.length) list = [...other, ...list.filter((b) => o.avoid!.includes(b))];
  }
  return routed(role, cfg, list);
}

/** Up to `n` backends for n parallel runs (verifier votes), spread over different backends. */
export async function backendsFor(role: Role, cfg: Config, n: number, o: RouteOptions = {}): Promise<Backend[]> {
  if (o.override || !cfg.agents.spreadVotes || n <= 1) {
    const b = await backendFor(role, cfg, o);
    return Array.from({ length: Math.max(1, n) }, () => b);
  }
  const list = await candidates(role, cfg);
  if (list.length === 0) return [await backendFor(role, cfg, o)];
  return Array.from({ length: n }, (_, i) => {
    const rotated = [...list.slice(i % list.length), ...list.slice(0, i % list.length)];
    return routed(role, cfg, rotated);
  });
}

/** Whether levi picks a model per finding. Not with one backend for everything. */
export const picksPerFinding = (cfg: Config, override?: BackendName): boolean => cfg.agents.routing === "on" && cfg.agents.mode === "auto" && !override;

/**
 * Who tries a finding first, and who takes over when a check rejects the result: one or two steps.
 * Only models the user has already set up: a backend's lightModel, then its main model.
 */
export async function ladder(role: "fix" | "test", cfg: Config, level: Level): Promise<Backend[]> {
  const list = await candidates(role, cfg);
  if (!list.length) return [await backendFor(role, cfg)]; // throws, and says why
  // A test starts on a light backend, which can be another program than the strong one. A pinned role stays where it is.
  const pinned = cfg.agents.roles[role] !== undefined;
  const deep = role === "test" && !pinned ? (await Promise.all(tierOrder("deep", cfg).map(async (n) => ((await unavailable(n, cfg)) ? [] : [n])))).flat() : list;
  const strong = routed(role, cfg, deep.length ? deep : list, false);
  if (role === "fix" ? level !== "easy" : level === "hard") return [strong];
  const [a, b] = [list[0]!, strong.name];
  if (a === b && agentTarget(a, withLightModel(a, cfg)).model === agentTarget(b, cfg).model) return [strong];
  return [routed(role, cfg, list, true), strong];
}

/** A backend that runs on list[0], on light roles with its lightModel, and falls back down the list. */
function routed(role: Role, cfg: Config, list: BackendName[], light = ROLE_TIER[role] === "light" && cfg.agents.mode !== "single"): Backend {
  return {
    name: list[0]!,
    unavailable: async (c) => unavailable(list[0]!, c),
    async run(task: AgentTask) {
      let lastErr: unknown;
      for (let i = 0; i < list.length; i++) {
        const name = list[i]!;
        const b = await getBackend(name);
        const t = light ? { ...task, ctx: { ...task.ctx, cfg: withLightModel(name, task.ctx.cfg) } } : task;
        try {
          return await b.run(t);
        } catch (e) {
          lastErr = e;
          const msg = (e as Error)?.message ?? String(e);
          const kind = classifyFailure(msg);
          const next = list[i + 1];
          if (!cfg.agents.fallback || kind === "other" || !next) throw e;
          if (EDITING.has(task.role) && (await changedFiles(task.ctx.root).catch(() => ["?"])).length > 0) throw e;
          log.warn(`${agentBadge(name)} ${kind.replace("_", " ")}: ${msg.split("\n")[0]!.slice(0, 120)}`);
          log.info(`↪ falling back to ${agentBadge(next)}`);
        }
      }
      throw lastErr;
    },
  };
}

/** role → backend, model and destination, for `levi doctor`. */
export async function routingTable(cfg: Config): Promise<Array<{ role: Role; backend?: BackendName; model?: string; where?: string; fallbacks: BackendName[] }>> {
  const roles = Object.keys(ROLE_TIER) as Role[];
  return Promise.all(
    roles.map(async (role) => {
      const list = await candidates(role, cfg);
      const b = list[0];
      if (!b) return { role, fallbacks: [] };
      const c = ROLE_TIER[role] === "light" && cfg.agents.mode !== "single" ? withLightModel(b, cfg) : cfg;
      const t = agentTarget(b, c);
      return { role, backend: b, model: t.model, where: t.where, fallbacks: list.slice(1) };
    }),
  );
}
