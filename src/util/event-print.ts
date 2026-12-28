import type { LeviEvent, Usage } from "./events.js";
import { blue, bold, dim, green, red, yellow } from "./log.js";

export interface PrintOptions {
  /** Print prompts, texts and tool results in full instead of one line each. */
  full?: boolean;
  /** Include `log` events (the normal progress lines): on for replay, off live (they are printed anyway). */
  includeLog?: boolean;
}

const k = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n));
const secs = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`);
const oneLine = (s: string, max: number) => {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
};
const block = (s: string) =>
  s
    .split("\n")
    .map((l) => `        ${dim("│")} ${l}`)
    .join("\n");
const str = (v: unknown) => (typeof v === "string" ? v : v === undefined ? "" : JSON.stringify(v));

/** "9 turns · in 6.8k · cache 33.7k · out 1.7k · $0.0951" */
export function formatUsage(u: Usage | undefined, backend?: string): string {
  if (!u || !u.reported) return `usage not reported${backend ? ` by ${backend}` : ""}`;
  return [
    u.agents !== undefined ? `${u.agents} agent run${u.agents === 1 ? "" : "s"}` : "",
    u.turns ? `${u.turns} turns` : "",
    `in ${k(u.input_tokens)}`,
    u.cache_read_tokens ? `cache ${k(u.cache_read_tokens)}` : "",
    `out ${k(u.output_tokens)}`,
    u.cost_usd !== undefined ? `$${u.cost_usd.toFixed(4)}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

/** One event as terminal text, or null to skip it. */
export function formatEvent(e: LeviEvent, o: PrintOptions = {}): string | null {
  const time = dim(`+${(e.ms / 1000).toFixed(1).padStart(6)}s`);
  const who = e.agent !== undefined ? blue(`[a${e.agent}]`) : "    ";
  const head = `${time} ${who}`;
  const w = o.full ? Infinity : 160;
  switch (e.type) {
    case "run.start":
      return `${head} ${bold("run")} ${str(e.command)} ${dim(str(e.run ?? e.run))}${e.file ? dim(`  log: ${str(e.file)}`) : ""}`;
    case "run.end": {
      const u = e.usage as Usage | undefined;
      return `${head} ${bold("run end")} exit ${str(e.exitCode)} ${dim(secs(Number(e.ms_total ?? 0)))}${u?.agents ? dim(` · ${formatUsage(u)}`) : ""}${e.error ? ` ${red(str(e.error))}` : ""}`;
    }
    case "log":
      return o.includeLog ? `${head} ${dim(str(e.level).padEnd(5))} ${str(e.msg)}` : null;
    case "exec.start":
      return null;
    case "exec.end": {
      const ok = e.exitCode === 0;
      return `${head} ${dim("$")} ${oneLine(`${str(e.cmd)} ${(e.args as string[] | undefined)?.join(" ") ?? ""}`, o.full ? 2000 : 120)} ${(ok ? dim : yellow)(`exit ${str(e.exitCode)}${e.timedOut ? " TIMEOUT" : ""} ${secs(Number(e.duration ?? 0))}`)}`;
    }
    case "agent.start": {
      const line = `${head} ${green("▶ agent")} ${bold(str(e.role))} · ${str(e.backend)}${e.label ? ` · ${str(e.label)}` : ""} ${dim(`(system ${k(str(e.system).length)}, prompt ${k(str(e.prompt).length)} chars)`)}`;
      return o.full ? `${line}\n${dim("        system:")}\n${block(str(e.system))}\n${dim("        prompt:")}\n${block(str(e.prompt))}` : line;
    }
    case "agent.init": {
      const mcp = (e.mcp_servers as Array<{ name: string; status: string }> | undefined) ?? [];
      const bad = mcp.some((m) => m.status !== "connected");
      return `${head}   ${dim(`⚙ ${str(e.model)} · ${Number(e.tools ?? 0)} tools`)} ${mcp.map((m) => (m.status === "connected" ? dim : red)(`mcp ${m.name}: ${m.status}`)).join(" ")}${bad ? red("  ← the agent cannot reach levi's tools") : ""}`;
    }
    case "agent.text":
      return o.full ? `${head}   ${bold("💬")}\n${block(str(e.text))}` : `${head}   💬 ${oneLine(str(e.text), w)}`;
    case "agent.thinking":
      return str(e.text).trim() ? (o.full ? `${head}   ${dim("… thinking")}\n${block(dim(str(e.text)))}` : `${head}   ${dim(`… ${oneLine(str(e.text), w)}`)}`) : null;
    case "agent.tool_use":
      // The tool call itself is shown from the tool.call event (in-process or MCP).
      return null;
    case "agent.usage": {
      const parts = [
        e.turns !== undefined ? `${str(e.turns)} turns` : "",
        e.input_tokens !== undefined ? `in ${k(Number(e.input_tokens))}` : "",
        e.cache_read_tokens ? `cache ${k(Number(e.cache_read_tokens))}` : "",
        e.output_tokens !== undefined ? `out ${k(Number(e.output_tokens))}` : "",
        e.cost_usd !== undefined ? `$${Number(e.cost_usd).toFixed(4)}` : "",
        e.model ? str(e.model) : "",
        e.stop_reason ? `stop: ${str(e.stop_reason)}` : "",
      ].filter(Boolean);
      return `${head}   ${dim(`Σ ${parts.join(" · ")}`)}`;
    }
    case "tool.call":
      return `${head}   ${yellow("→")} ${bold(str(e.tool))} ${dim(oneLine(str(e.input), o.full ? 4000 : 140))}${e.src === "mcp" ? dim(" (mcp)") : ""}`;
    case "tool.result": {
      const mark = e.isError ? red("✗") : green("←");
      const sum = `${mark} ${str(e.tool)} ${dim(`${k(Number(e.chars ?? str(e.text).length))} chars, ${secs(Number(e.duration ?? 0))}`)}`;
      if (o.full) return `${head}   ${sum}\n${block(str(e.text))}`;
      return `${head}   ${sum}${e.isError ? ` ${red(oneLine(str(e.text), 140))}` : ""}`;
    }
    case "agent.end": {
      const line = `${head} ${green("■ agent done")} ${dim(`${secs(Number(e.ms_total ?? 0))} · ${formatUsage(e.usage as Usage | undefined)}`)}`;
      return o.full && e.text ? `${line}\n${block(str(e.text))}` : `${line} ${dim(oneLine(str(e.text), 100))}`;
    }
    case "agent.error":
      return `${head} ${red("■ agent failed")} ${dim(`${secs(Number(e.ms_total ?? 0))} · ${formatUsage(e.usage as Usage | undefined)}`)} ${red(str(e.error))}`;
    default:
      return `${head} ${String((e as { type?: unknown }).type)} ${dim(oneLine(JSON.stringify(e), 200))}`;
  }
}
