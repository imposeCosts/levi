import { readFileSync } from "node:fs";
import { formatEvent } from "../util/event-print.js";
import { addUsage, emptyUsage, listRuns, logsDir, parseEvents, type LeviEvent, noop, tailEvents } from "../util/events.js";
import { bold, dim, log } from "../util/log.js";

export interface LogsOptions {
  follow?: boolean;
  full?: boolean;
  agent?: number;
  type?: string;
  json?: boolean;
}

/** Summary of one run for the list view. */
export function summarize(events: LeviEvent[]): {
  command: string;
  start: string;
  ms: number;
  exit: unknown;
  agents: number;
  tools: number;
  toolErrors: number;
  costUsd: number;
  inputTokens: number;
  cacheReadTokens: number;
  outputTokens: number;
  error?: string;
} {
  const start = events.find((e) => e.type === "run.start");
  const end = events.find((e) => e.type === "run.end");
  // Summed from the agent.usage events, so it also works for runs that were cut off.
  const usage = emptyUsage();
  for (const e of events) if (e.type === "agent.usage") addUsage(usage, e);
  const costUsd = usage.cost_usd ?? 0;
  return {
    command: String(start?.command ?? "?"),
    start: String(start?.t ?? events[0]?.t ?? ""),
    ms: Number(end?.ms_total ?? (events.length ? events.at(-1)!.ms : 0)),
    exit: end ? end.exitCode : "running?",
    agents: events.filter((e) => e.type === "agent.start").length,
    tools: events.filter((e) => e.type === "tool.call").length,
    toolErrors: events.filter((e) => e.type === "tool.result" && e.isError).length,
    costUsd,
    inputTokens: usage.input_tokens,
    cacheReadTokens: usage.cache_read_tokens,
    outputTokens: usage.output_tokens,
    error: end?.error as string | undefined,
  };
}

export async function logs(root: string, runArg: string | undefined, o: LogsOptions): Promise<number> {
  const runs = listRuns(root);
  if (!runArg && !o.follow) {
    if (runs.length === 0) {
      log.info(`no event logs yet in ${logsDir(root)} (they are written by every levi command once .levi/ exists)`);
      return 0;
    }
    console.log(bold("run".padEnd(42)) + bold("command  ") + bold("time     ") + bold("exit  ") + bold("agents  ") + bold("tool calls (errors)  ") + bold("tokens in / cache / out   ") + bold("cost"));
    for (const r of runs.slice(-25)) {
      const s = summarize(parseEvents(readFileSync(r.file, "utf8")));
      console.log(
        `${r.id.padEnd(42)}${s.command.padEnd(9)}${`${(s.ms / 1000).toFixed(1)}s`.padEnd(9)}${String(s.exit).padEnd(6)}${String(s.agents).padEnd(8)}${`${s.tools} (${s.toolErrors})`.padEnd(21)}${(s.agents ? `${kTok(s.inputTokens)} / ${kTok(s.cacheReadTokens)} / ${kTok(s.outputTokens)}` : "—").padEnd(26)}${s.costUsd ? `$${s.costUsd.toFixed(3)}` : dim("—")}`,
      );
    }
    console.log(dim(`\nlevi logs latest [--full] [-a <agent>] [-t agent.text,tool.call] [-f]`));
    return 0;
  }

  const want = !runArg || runArg === "latest" ? runs.at(-1) : (runs.find((r) => r.id === runArg) ?? pickUnique(runs, runArg));
  if (!want) throw new Error(runArg && runArg !== "latest" ? `no run matches "${runArg}" (see \`levi logs\`)` : "no event logs yet");

  const types = o.type ? new Set(o.type.split(",").map((t) => t.trim())) : null;
  const keep = (e: LeviEvent) => (o.agent === undefined || e.agent === o.agent) && (!types || types.has(e.type));
  const print = (e: LeviEvent) => {
    if (!keep(e)) return;
    if (o.json) return console.log(JSON.stringify(e));
    const line = formatEvent(e, { full: o.full, includeLog: true });
    if (line) console.log(line);
  };

  if (!o.json) console.error(dim(`${want.file}\n`));
  if (!o.follow) {
    for (const e of parseEvents(readFileSync(want.file, "utf8"))) print(e);
    return 0;
  }
  // Follow: print what is there, then poll for more until the run ends (or Ctrl-C).
  await new Promise<void>((resolve) => {
    const keepAlive = setInterval(noop, 1 << 30);
    let stop = noop;
    const finish = () => {
      clearInterval(keepAlive);
      setImmediate(() => stop());
      resolve();
    };
    stop = tailEvents(
      want.file,
      (e) => {
        print(e);
        if (e.type === "run.end" && e.src === "cli") finish();
      },
      { intervalMs: 300 },
    );
    process.once("SIGINT", finish);
  });
  return 0;
}

const kTok = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n));

function pickUnique<T extends { id: string }>(runs: T[], part: string): T | undefined {
  const m = runs.filter((r) => r.id.includes(part));
  if (m.length > 1)
    throw new Error(
      `"${part}" matches ${m.length} runs: ${m
        .slice(-5)
        .map((r) => r.id)
        .join(", ")}`,
    );
  return m[0];
}
