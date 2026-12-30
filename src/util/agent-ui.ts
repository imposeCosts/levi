import type { Config } from "../config/schema.js";
import type { AgentEndInfo, EventType } from "./events.js";
import { formatUsage } from "./event-print.js";
import { blue, bold, cyan, dim, fg, green, magenta, printLine, red, setStatusLine } from "./log.js";

// ---------------------------------------------------------------------------
// How each agent backend looks in the terminal, and where it sends the code.
// ---------------------------------------------------------------------------

interface Look {
  icon: string;
  name: string;
  paint: (s: string) => string;
}

const LOOKS: Record<string, Look> = {
  "claude-code": { icon: "✻", name: "Claude Code", paint: fg(208) },
  "anthropic-api": { icon: "✻", name: "Claude API", paint: fg(208) },
  codex: { icon: "◎", name: "Codex", paint: cyan },
  opencode: { icon: "▣", name: "opencode", paint: magenta },
  cursor: { icon: "⬢", name: "Cursor", paint: blue },
  grok: { icon: "◇", name: "Grok", paint: blue },
  antigravity: { icon: "▲", name: "Antigravity", paint: blue },
  ollama: { icon: "◉", name: "Ollama", paint: green },
};

const lookOf = (backend: string): Look => LOOKS[backend] ?? { icon: "◆", name: backend, paint: bold };

/** "✻ Claude Code", in the backend's colour. */
export function agentBadge(backend: string): string {
  const l = lookOf(backend);
  return l.paint(bold(`${l.icon} ${l.name}`));
}

const LOCAL_HOST = /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(:\d+)?\/?$/i;
const LOCAL_PROVIDERS = new Set(["ollama", "lmstudio", "llama.cpp", "llamacpp", "local", "vllm"]);

/** The model and where the prompt goes, for the "calling" line. */
export function agentTarget(backend: string, cfg?: Config): { model?: string; where: string; local: boolean } {
  const b = cfg?.backends;
  switch (backend) {
    case "claude-code":
      return { model: b?.claudeCode.model, where: "Anthropic", local: false };
    case "anthropic-api":
      return { model: b?.anthropic.model, where: "Anthropic API", local: false };
    case "codex":
      return { model: b?.codex.model, where: "OpenAI", local: false };
    case "cursor":
      return { model: b?.cursor.model, where: "Cursor", local: false };
    case "grok":
      return { model: b?.grok.model, where: "xAI", local: false };
    case "antigravity":
      return { model: b?.antigravity.model, where: "Google", local: false };
    case "ollama": {
      const host = b?.ollama.host ?? "";
      const local = !host || LOCAL_HOST.test(host);
      return { model: b?.ollama.model, where: local ? "this machine" : host.replace(/^https?:\/\//, ""), local };
    }
    case "opencode": {
      const model = b?.opencode.model;
      const provider = model?.split("/")[0];
      if (!provider) return { model, where: "opencode's default model", local: false };
      const local = LOCAL_PROVIDERS.has(provider.toLowerCase());
      return { model, where: local ? "this machine" : provider, local };
    }
    default:
      return { where: backend, local: false };
  }
}

// ---------------------------------------------------------------------------
// Live tracking of running agents
// ---------------------------------------------------------------------------

interface Running {
  backend: string;
  role: string;
  label?: string;
  model?: string;
  t0: number;
  tools: number;
  turns: number;
  doing: string;
}

const running = new Map<number, Running>();
let printLines = true;
let frame = 0;
const SPIN = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/** print: write the calling/done lines (off in --debug, where the event lines say the same). */
export function configureAgentUi(o: { print: boolean; live: boolean }): void {
  printLines = o.print;
  liveOn = o.live;
}
let liveOn = true;

/** "42s", "3m 05s", "1h 02m". */
export function elapsed(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

const short = (s: string, max: number) => {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};

/** "read_file src/api/auth.py" from a tool call. MCP prefixes are dropped. */
export function describeTool(tool: unknown, input: unknown): string {
  const name = String(tool ?? "tool").replace(/^(?:mcp__[^_]+(?:_[^_]+)*?__|Run mcp_levi_)/, "");
  let arg = "";
  if (input && typeof input === "object") {
    const o = input as Record<string, unknown>;
    const v = o.path ?? o.file_path ?? o.pattern ?? o.query ?? o.command ?? o.url ?? Object.values(o).find((x) => typeof x === "string");
    if (typeof v === "string") arg = v;
    else if (Array.isArray(v)) arg = v.join(" ");
  } else if (typeof input === "string") arg = input;
  return arg ? `${name} ${short(arg, 60)}` : name;
}

function startLine(r: Running, where: string, local: boolean): string {
  const label = r.label ? dim(` · ${short(r.label, 70)}`) : "";
  const dest = local ? `on ${where}` : `→ ${where}`;
  return `${blue("↗")} ${bold("calling")} ${agentBadge(r.backend)} ${dim("·")} ${r.role} agent${label} ${dim(`(${dest}${r.model ? `, ${r.model}` : ""})`)}`;
}

/** The line after each agent run: badge, role, time, tokens. */
export function endLine(a: AgentEndInfo): string {
  const mark = a.error ? red("✗") : green("✓");
  const label = a.label ? dim(` · ${short(a.label, 60)}`) : "";
  const status = a.error ? ` ${red(`failed: ${short(a.error, 80)}`)}` : "";
  return `${mark} ${agentBadge(a.backend)} ${dim("·")} ${a.role} agent${label}${status} ${dim(`· ${elapsed(a.ms)} · ${formatUsage(a.usage, a.backend)}`)}`;
}

/** Shown only while an agent runs (onAgentDone takes the line away), so there is always one. */
function statusText(): string {
  const now = Date.now();
  const spin = blue(SPIN[frame++ % SPIN.length]!);
  const list = [...running.values()];
  if (list.length === 1) {
    const r = list[0]!;
    const tools = r.tools ? ` · ${r.tools} tool call${r.tools === 1 ? "" : "s"}` : "";
    return `${spin} ${agentBadge(r.backend)} ${r.role} agent ${dim(`${elapsed(now - r.t0)}${tools} ·`)} ${r.doing}`;
  }
  const by = new Map<string, number>();
  for (const r of list) by.set(r.backend, (by.get(r.backend) ?? 0) + 1);
  const badges = [...by].map(([b, n]) => `${agentBadge(b)}${n > 1 ? dim(` ×${n}`) : ""}`).join(" ");
  const roles = [...new Set(list.map((r) => r.role))].join(", ");
  const oldest = Math.min(...list.map((r) => r.t0));
  const tools = list.reduce((n, r) => n + r.tools, 0);
  return `${spin} ${bold(`${list.length} agents`)} ${badges} ${dim(`· ${roles} · ${elapsed(now - oldest)} · ${tools} tool calls`)}`;
}

/** Feed from the event stream: agent.start / init / tool_use / text / thinking / usage. */
export function onAgentActivity(agent: number, type: EventType, data: Record<string, unknown>): void {
  if (type === "agent.start") {
    const backend = String(data.backend ?? "?");
    // The backend wrapper puts model and destination in the start event (it has the config).
    const fallback = agentTarget(backend);
    const target = {
      model: typeof data.model === "string" ? data.model : fallback.model,
      where: typeof data.where === "string" ? data.where : fallback.where,
      local: typeof data.local === "boolean" ? data.local : fallback.local,
    };
    const r: Running = {
      backend,
      role: String(data.role ?? "agent"),
      label: typeof data.label === "string" ? data.label : undefined,
      model: target.model,
      t0: Date.now(),
      tools: 0,
      turns: 0,
      doing: dim("waiting for the model…"),
    };
    running.set(agent, r);
    if (printLines) printLine(startLine(r, target.where, target.local));
    if (liveOn) setStatusLine(statusText);
    return;
  }
  const r = running.get(agent);
  if (!r) return;
  switch (type) {
    case "agent.init":
      if (typeof data.model === "string" && data.model) r.model = data.model;
      break;
    case "agent.tool_use":
      r.tools++;
      r.doing = `${dim("→")} ${describeTool(data.tool, data.input)}`;
      break;
    case "agent.thinking":
      r.doing = dim("thinking…");
      break;
    case "agent.text":
      r.doing = dim("writing…");
      break;
    case "agent.usage":
      if (typeof data.turns === "number") r.turns = data.turns;
      break;
  }
}

/** Called when a run ends: drop it from the status line and print its result. */
export function onAgentDone(a: AgentEndInfo): void {
  running.delete(a.agent);
  if (running.size === 0) setStatusLine(null);
  if (printLines) printLine(endLine(a));
}
