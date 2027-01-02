import { input } from "@inquirer/prompts";
import type { AgentSession } from "../agents/backend.js";
import { backendFor } from "../agents/router.js";
import { BASE, threatContext } from "../agents/prompts.js";
import type { BackendName } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { cvssText } from "../triage/cvss.js";
import { ProjectState } from "../config/state.js";
import { openFindings } from "../triage/ledger.js";
import { configureAgentUi, elapsed } from "../util/agent-ui.js";
import { runUsage } from "../util/events.js";
import { bold, cyan, dim, isVerbose, log, magenta, visibleLength } from "../util/log.js";
import { renderMarkdown } from "../util/markdown-term.js";
import { wrapUntrusted } from "../util/untrusted.js";

/** Backends run one task at a time, so earlier turns travel in the prompt. */
const MAX_HISTORY_CHARS = 24_000;
const MAX_FINDINGS = 40;

export interface Turn {
  question: string;
  answer: string;
}

const SYSTEM = `${BASE}

Your job: answer the developer's questions about this project and about security in general. You can read and search the code but cannot change files or run commands; for changes, point them to \`levi fix\`, \`levi deps\` or \`levi upgrade\`. Cite file paths and line numbers for claims about the code, and say when you do not know. Your answer is read in a terminal: use short paragraphs and lists, with no tables. Lead with the answer and stay under 150 words unless asked for detail. When the question is too broad to answer, reply with one short clarifying question and at most four options, without volunteering other findings.`;

const transcript = (t: Turn) => `Developer: ${t.question}\nYou: ${t.answer}`;

/** The newest turns that fit the history budget. */
function keptTurns(history: Turn[]): string[] {
  const kept: string[] = [];
  let size = 0;
  for (const t of [...history].reverse()) {
    const text = transcript(t);
    size += text.length;
    if (size > MAX_HISTORY_CHARS) break;
    kept.unshift(text);
  }
  return kept;
}

export function contextStatus(history: Turn[]): string {
  const dropped = history.length - keptTurns(history).length;
  if (dropped) return `context full: ${dropped} oldest message${dropped === 1 ? "" : "s"} forgotten (/clear starts over)`;
  const used = history.reduce((n, t) => n + transcript(t).length, 0);
  return `${Math.floor((1 - used / MAX_HISTORY_CHARS) * 100)}% context left`;
}

export function chatPrompt(context: string, history: Turn[], question: string): string {
  const kept = keptTurns(history);
  return [context, kept.length ? `Conversation so far:\n${kept.join("\n\n")}` : "", `Developer: ${question}`].filter(Boolean).join("\n\n");
}

function projectContext(state: ProjectState): string {
  const open = openFindings(state.ledger()).sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  const lines = open
    .slice(0, MAX_FINDINGS)
    .map((f) => `${f.severity}${f.cvss ? ` (CVSS ${cvssText(f.cvss)})` : ""} ${f.ruleId} ${f.file ?? f.packageName ?? ""}${f.line ? `:${f.line}` : ""} ${f.title}`);
  return [
    threatContext(state.threatModel(), state.project(), state.priorReports().reports),
    lines.length ? `Open findings (${open.length}, most severe first):\n${wrapUntrusted(lines.join("\n"), "findings")}` : "No open findings recorded.",
  ].join("\n\n");
}

/** Model output can quote repository content: never pass its escape sequences to the terminal. */
const printable = (s: string) => s.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");

function banner(lines: string[]): void {
  const width = Math.max(...lines.map(visibleLength));
  const edge = (l: string, r: string) => dim(`${l}${"─".repeat(width + 2)}${r}`);
  log.info([edge("╭", "╮"), ...lines.map((l) => `${dim("│")} ${l}${" ".repeat(width - visibleLength(l))} ${dim("│")}`), edge("╰", "╯")].join("\n"));
}

export async function chat(root: string, question: string | undefined, opts: { backend?: BackendName }): Promise<void> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first");
  if (!question && !process.stdin.isTTY) throw new Error('no terminal: pass the question, e.g. levi chat "what should I fix first?"');

  const cfg = state.config();
  const backend = await backendFor("chat", cfg, { override: opts.backend });
  const history: Turn[] = [];
  const session: AgentSession = {};
  // The spinner is enough here: no "calling" and token lines around every answer.
  if (!isVerbose()) configureAgentUi({ print: false, live: true });
  const tty = !!process.stdout.isTTY;
  const ask = async (q: string) => {
    const started = Date.now();
    const spent = runUsage().cost_usd ?? 0;
    const { text, backend: answered } = await backend.run({
      role: "chat",
      system: SYSTEM,
      prompt: chatPrompt(projectContext(state), history, q),
      resumePrompt: `Developer: ${q}`,
      session,
      ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
      stateRoot: root,
    });
    history.push({ question: q, answer: text });
    // A turn answered elsewhere (fallback) is missing from the session: start a new one next time.
    if (answered !== "claude-code") session.id = session.contextLeft = undefined;
    const answer = printable(text).trim();
    // Piped output stays as the agent wrote it.
    if (!tty) return console.log(answer);
    const color = !process.env.NO_COLOR;
    const body = renderMarkdown(answer, { width: Math.min(process.stdout.columns || 80, 90) - 2, color }).split("\n");
    console.log(`\n${body.map((l, i) => (i === 0 ? `${color ? magenta("●") : "●"} ${l}` : l && `  ${l}`)).join("\n")}`);
    const cost = (runUsage().cost_usd ?? 0) - spent;
    log.info(
      dim(
        `\n  ${elapsed(Date.now() - started)}${cost > 0 ? ` · $${cost.toFixed(2)}` : ""}${question ? "" : ` · ${session.contextLeft === undefined ? contextStatus(history) : `${session.contextLeft}% context left`}`}`,
      ),
    );
  };

  state.ensure();
  if (question) return ask(question);

  banner([`${magenta("✻")} ${bold("levi chat")}`, dim(`${state.project().name} · ${backend.name} · read-only`)]);
  log.info(dim('  Try "what should I fix first?" or "explain threat T1". /help lists commands.'));
  for (;;) {
    let q: string;
    try {
      log.info("");
      q = (await input({ message: "", theme: { prefix: cyan("›") } })).trim();
    } catch (e) {
      if ((e as Error).name === "ExitPromptError") return;
      throw e;
    }
    if (/^\/?(exit|quit|ext)$/i.test(q)) return;
    if (q === "/clear") {
      history.length = 0;
      session.id = session.contextLeft = undefined;
      log.info("conversation cleared");
    } else if (q === "/help") {
      log.info(dim("  /clear  start a new conversation\n  exit    leave (also /exit, quit or Ctrl-C)"));
    } else if (/^\/\w+$/.test(q)) {
      log.warn(`unknown command ${q} (see /help)`);
    } else if (q) {
      // A failed answer (rate limit, timeout) should not end the session.
      await ask(q).catch((e: Error) => log.error(e.message));
    }
  }
}
