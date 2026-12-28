import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readSync, rmSync, statSync } from "node:fs";
import path from "node:path";

/**
 * Event log: what levi did, step by step, including every exchange with an
 * agent (prompt, text, tool calls and results, usage).
 *
 *  - File: one JSONL file per run in .levi/.work/logs/ (git-ignored), always
 *    written when .levi/ exists, last MAX_RUNS kept. Read with `levi logs`.
 *  - Live: with --debug, events are also printed to stderr as they happen.
 *
 * The MCP server that Claude Code / Codex start is a separate process: it gets
 * the log file, run id and agent id as arguments and appends its tool events
 * to the same file. In --debug mode the parent tails the file to show them.
 *
 * Known secret formats are masked before anything is written or printed.
 */

export type EventType =
  | "run.start"
  | "run.end"
  | "log"
  | "exec.start"
  | "exec.end"
  | "agent.start"
  | "agent.init"
  | "agent.end"
  | "agent.error"
  | "agent.text"
  | "agent.thinking"
  | "agent.tool_use"
  | "agent.usage"
  | "tool.call"
  | "tool.result";

export interface LeviEvent {
  t: string;
  /** ms since the run started (per process). */
  ms: number;
  run: string;
  seq: number;
  src: "cli" | "mcp";
  pid: number;
  /** Agent invocation id within the run (1, 2, ...), when the event belongs to one. */
  agent?: number;
  type: EventType;
  [k: string]: unknown;
}

export const MAX_RUNS = 50;

/** Token usage summed over an agent run, or over every agent in a levi run. */
export interface Usage {
  /** Agent invocations counted (run totals only). */
  agents?: number;
  turns: number;
  input_tokens: number;
  cache_read_tokens: number;
  output_tokens: number;
  /** Only Claude Code reports a cost. */
  cost_usd?: number;
  /** false when the backend reported no usage at all (e.g. codex). */
  reported: boolean;
}

export const emptyUsage = (): Usage => ({ turns: 0, input_tokens: 0, cache_read_tokens: 0, output_tokens: 0, reported: false });

/** Add one `agent.usage` event's numbers. Turns are a running count, so they take the max. */
export function addUsage(u: Usage, e: Record<string, unknown>): void {
  u.reported = true;
  u.turns = Math.max(u.turns, Number(e.turns ?? 0) || 0);
  u.input_tokens += Number(e.input_tokens ?? 0) || 0;
  u.cache_read_tokens += Number(e.cache_read_tokens ?? 0) || 0;
  u.output_tokens += Number(e.output_tokens ?? 0) || 0;
  if (e.cost_usd !== undefined) u.cost_usd = (u.cost_usd ?? 0) + (Number(e.cost_usd) || 0);
}

function addTotals(total: Usage, u: Usage): void {
  total.agents = (total.agents ?? 0) + 1;
  total.turns += u.turns;
  total.input_tokens += u.input_tokens;
  total.cache_read_tokens += u.cache_read_tokens;
  total.output_tokens += u.output_tokens;
  if (u.cost_usd !== undefined) total.cost_usd = (total.cost_usd ?? 0) + u.cost_usd;
  if (u.reported) total.reported = true;
}

export interface AgentEndInfo {
  agent: number;
  role: string;
  backend: string;
  label?: string;
  ms: number;
  usage: Usage;
  error?: string;
}
const FILE_FIELD_MAX = 100_000;

interface State {
  run: string;
  file: string | null;
  src: "cli" | "mcp";
  debug: false | "on" | "full";
  started: number;
  seq: number;
  agentSeq: number;
  fixedAgent?: number;
  printer: (e: LeviEvent) => void;
  agentUsage: Map<number, Usage>;
  total: Usage;
  onAgentEnd: (a: AgentEndInfo) => void;
  onActivity: ActivityListener;
}

/** Sees every event inside an agent run as it happens (for the live status line), logged or not. */
export type ActivityListener = (agent: number, type: EventType, data: Record<string, unknown>) => void;

/** Does nothing: for listeners nobody set. */
export const noop = (): void => {};

let st: State = {
  run: "none",
  file: null,
  src: "cli",
  debug: false,
  started: Date.now(),
  seq: 0,
  agentSeq: 0,
  printer: noop,
  agentUsage: new Map(),
  total: emptyUsage(),
  onAgentEnd: noop,
  onActivity: noop,
};

const agentCtx = new AsyncLocalStorage<number>();

export function logsDir(stateRoot: string): string {
  return path.join(stateRoot, ".levi", ".work", "logs");
}

export function newRunId(command: string, now = new Date()): string {
  const stamp = now.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
  return `${stamp}-${command.replace(/[^a-z0-9-]/gi, "")}-${randomBytes(2).toString("hex")}`;
}

export interface InitOptions {
  command: string;
  /** Repo holding .levi/; no file is written when it has no .levi/. */
  stateRoot?: string;
  debug?: false | "on" | "full";
  eventLog?: boolean;
  printer?: (e: LeviEvent) => void;
  /** Called when an agent run ends, with its token usage (also when the event log is off). */
  onAgentEnd?: (a: AgentEndInfo) => void;
  onActivity?: ActivityListener;
  argv?: string[];
}

/** Start the run in the CLI process. */
export function initEvents(o: InitOptions): { run: string; file: string | null } {
  const run = newRunId(o.command);
  let file: string | null = null;
  if (o.eventLog !== false && o.stateRoot && existsSync(path.join(o.stateRoot, ".levi"))) {
    const dir = logsDir(o.stateRoot);
    try {
      mkdirSync(dir, { recursive: true });
      file = path.join(dir, `${run}.jsonl`);
      pruneLogs(dir);
    } catch {
      file = null;
    }
  }
  st = {
    run,
    file,
    src: "cli",
    debug: o.debug ?? false,
    started: Date.now(),
    seq: 0,
    agentSeq: 0,
    printer: o.printer ?? noop,
    agentUsage: new Map(),
    total: emptyUsage(),
    onAgentEnd: o.onAgentEnd ?? noop,
    onActivity: o.onActivity ?? noop,
  };
  emit("run.start", { command: o.command, argv: (o.argv ?? []).map((a) => clip(a, 300)), cwd: process.cwd(), node: process.version, file });
  return { run, file };
}

/** Join the parent's run from the MCP server process. */
export function joinEvents(o: { file: string; run: string; agent?: number; started?: number }): void {
  // `started` is the parent's start time, so `ms` lines up across both processes.
  st = {
    run: o.run,
    file: o.file,
    src: "mcp",
    debug: false,
    started: o.started && Number.isFinite(o.started) ? o.started : Date.now(),
    seq: 0,
    agentSeq: 0,
    fixedAgent: o.agent,
    printer: noop,
    agentUsage: new Map(),
    total: emptyUsage(),
    onAgentEnd: noop,
    onActivity: noop,
  };
}

export function eventsEnabled(): boolean {
  return st.file !== null || st.debug !== false;
}
export function debugMode(): State["debug"] {
  return st.debug;
}
export function currentRun(): { run: string; file: string | null } {
  return { run: st.run, file: st.file };
}
export function currentAgent(): number | undefined {
  return st.fixedAgent ?? agentCtx.getStore();
}

/** Arguments that make a child `levi mcp` log into this run. */
export function mcpEventArgs(): string[] {
  if (!st.file) return [];
  const a = currentAgent();
  return ["--events", st.file, "--run", st.run, "--run-start", String(st.started), ...(a !== undefined ? ["--agent", String(a)] : [])];
}

/** Token usage of all agent runs so far in this levi run. */
export function runUsage(): Usage {
  return { ...st.total };
}

/** Run `fn` as agent invocation N: every event inside it (also across awaits) carries that id. */
export async function withAgent<T>(meta: Record<string, unknown>, fn: (usage: Readonly<Usage>) => Promise<T>): Promise<T> {
  const id = ++st.agentSeq;
  const usage = emptyUsage();
  st.agentUsage.set(id, usage);
  return agentCtx.run(id, async () => {
    const t0 = Date.now();
    emit("agent.start", meta);
    const finish = (error?: string) => {
      st.agentUsage.delete(id);
      addTotals(st.total, usage);
      try {
        st.onAgentEnd({ agent: id, role: String(meta.role ?? "?"), backend: String(meta.backend ?? "?"), label: meta.label as string | undefined, ms: Date.now() - t0, usage, error });
      } catch {
        /* reporting must not break a run */
      }
    };
    try {
      const out = await fn(usage);
      emit("agent.end", { ms_total: Date.now() - t0, usage, ...(typeof out === "object" && out && "text" in out ? { text: (out as { text: string }).text } : {}) });
      finish();
      return out;
    } catch (e) {
      emit("agent.error", { ms_total: Date.now() - t0, usage, error: (e as Error).message });
      finish((e as Error).message);
      throw e;
    }
  });
}

export function emit(type: EventType, data: Record<string, unknown> = {}): void {
  const agent = currentAgent();
  // Usage is counted even when nothing is logged, so the end-of-run summary always works.
  if (type === "agent.usage" && agent !== undefined) {
    const u = st.agentUsage.get(agent);
    if (u) addUsage(u, data);
  }
  if (agent !== undefined) {
    try {
      st.onActivity(agent, type, data);
    } catch {
      /* the status line must never break a run */
    }
  }
  if (st.file === null && st.debug === false) return;
  const e: LeviEvent = {
    t: new Date().toISOString(),
    ms: Date.now() - st.started,
    run: st.run,
    seq: ++st.seq,
    src: st.src,
    pid: process.pid,
    ...(agent !== undefined ? { agent } : {}),
    type,
    ...(redactDeep(data) as Record<string, unknown>),
  };
  if (st.file) {
    try {
      appendFileSync(st.file, `${JSON.stringify(e, (_k, v) => (typeof v === "string" ? clip(v, FILE_FIELD_MAX) : v))}\n`);
    } catch {
      /* logging must never break a run */
    }
  }
  if (st.debug !== false) st.printer(e);
}

// ---------------------------------------------------------------------------
// Secrets and size
// ---------------------------------------------------------------------------

const SECRET_PATTERNS: RegExp[] = [
  /sk-ant-[A-Za-z0-9_-]{20,}/g,
  /sk-(proj-)?[A-Za-z0-9_-]{32,}/g,
  /gh[pousr]_[A-Za-z0-9]{30,}/g,
  /github_pat_[A-Za-z0-9_]{40,}/g,
  /glpat-[A-Za-z0-9_-]{20,}/g,
  /xox[abposr]-[A-Za-z0-9-]{10,}/g,
  /npm_[A-Za-z0-9]{36}/g,
  /\b(AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /AIza[0-9A-Za-z_-]{35}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, // JWT
];

export function redact(s: string): string {
  let out = s;
  for (const re of SECRET_PATTERNS) out = out.replace(re, (m) => `[REDACTED:${m.slice(0, 4)}…]`);
  return out;
}

function redactDeep(v: unknown, depth = 0): unknown {
  if (typeof v === "string") return redact(v);
  if (depth > 6 || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x) => redactDeep(x, depth + 1));
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactDeep(x, depth + 1)]));
}

export function clip(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max)}…[+${s.length - max} chars]` : s;
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

export function pruneLogs(dir: string, keep = MAX_RUNS): void {
  const files = readdirSync(dir)
    .filter((f) => f.endsWith(".jsonl"))
    .sort();
  for (const f of files.slice(0, Math.max(0, files.length - keep + 1))) rmSync(path.join(dir, f), { force: true });
}

export function listRuns(stateRoot: string): Array<{ id: string; file: string; size: number }> {
  const dir = logsDir(stateRoot);
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith(".jsonl"))
    .sort()
    .map((f) => ({ id: f.replace(/\.jsonl$/, ""), file: path.join(dir, f), size: statSync(path.join(dir, f)).size }));
}

export function parseEvents(text: string): LeviEvent[] {
  const out: LeviEvent[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line) as LeviEvent);
    } catch {
      /* partial line while being written */
    }
  }
  return out;
}

/**
 * Follow a JSONL file from `offset`, calling `onEvent` for each new complete
 * line. Returns a stop function; stopping drains what is already written.
 */
export function tailEvents(file: string, onEvent: (e: LeviEvent) => void, opts: { offset?: number; intervalMs?: number; filter?: (e: LeviEvent) => boolean } = {}): () => void {
  let offset = opts.offset ?? 0;
  let rest = "";
  const drain = () => {
    let size: number;
    try {
      size = statSync(file).size;
    } catch {
      return;
    }
    if (size <= offset) return;
    const fd = openSync(file, "r");
    try {
      const buf = Buffer.alloc(size - offset);
      readSync(fd, buf, 0, buf.length, offset);
      offset = size;
      const text = rest + buf.toString("utf8");
      const cut = text.lastIndexOf("\n");
      rest = cut >= 0 ? text.slice(cut + 1) : text;
      for (const e of parseEvents(cut >= 0 ? text.slice(0, cut) : "")) if (!opts.filter || opts.filter(e)) onEvent(e);
    } finally {
      closeSync(fd);
    }
  };
  const timer = setInterval(drain, opts.intervalMs ?? 200);
  timer.unref();
  return () => {
    clearInterval(timer);
    drain();
  };
}
