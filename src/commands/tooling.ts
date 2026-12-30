import { lstatSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { checkbox } from "@inquirer/prompts";
import { z } from "zod";
import { answerKey, cachedAnswer, saveAnswer } from "../agents/answer-cache.js";
import type { Backend } from "../agents/backend.js";
import { extractJson } from "../agents/parse.js";
import { toolingPrompt, toolingSystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import { type BackendName, type Config, DepPolicy } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { type AgentToolingItem, scanAgentTooling } from "../detect/agent-tooling.js";
import { type Approval, APPROVALS, approvalsText, approvalState, LABEL, needsApproval, readApprovals } from "../detect/approvals.js";
import { canAsk } from "../util/ask.js";
import { checkReceipt, flatView } from "../util/flat-view.js";
import { bold, dim, green, log, plain, red, yellow } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import { mapLimit } from "../util/pool.js";

const PROMPT_VERSION = 1;
/** Agent runs in one go. The rest is shown as not read. */
const MAX_READ = 20;

const Answer = z.object({
  does: z.string().default(""),
  can: z.array(z.string()).default([]),
  concern: z.enum(["none", "suspicious", "malicious"]),
  why: z.string().default(""),
});
export type ToolingAnswer = z.infer<typeof Answer>;

interface Row {
  item: AgentToolingItem;
  state: ReturnType<typeof approvalState>;
  /** What levi's own rules found in its files. */
  flags: string[];
  answer?: ToolingAnswer;
  /** The agent was asked and gave no usable answer. */
  failed?: string;
}

const flagged = (r: Row) => r.flags.length > 0 || !!r.failed || (!!r.answer && r.answer.concern !== "none");
const title = (r: Row) => `${LABEL[r.item.kind]} ${plain(r.item.name, 80)}`;

/** Ask an agent what one item can do. It sees only that item's files, under other names. */
export async function readTooling(root: string, item: AgentToolingItem, b: Backend, cfg: Config, state: { workDir: string }): Promise<ToolingAnswer> {
  const key = answerKey(String(PROMPT_VERSION), b.name, JSON.stringify(cfg.backends), item.kind, item.name, item.sha256);
  const known = cachedAnswer("tooling", key, Answer);
  if (known) return known;
  const files = item.files.flatMap((f): Array<[string, Buffer]> => {
    const abs = path.join(root, f);
    return lstatSync(abs, { throwIfNoEntry: false })?.isFile() ? [[f, readFileSync(abs)]] : [];
  });
  const view = flatView(files);
  try {
    const r = await b.run({
      role: "tooling",
      system: toolingSystem(),
      prompt: toolingPrompt({ kind: LABEL[item.kind], name: item.name, unread: view.left }),
      ctx: { root: view.dir, cfg, depPolicy: DepPolicy.parse({}), workDir: state.workDir },
      stateRoot: root,
      label: `read ${LABEL[item.kind]} ${item.name.slice(0, 60)}`,
    });
    const { receipt, ...a } = Answer.extend({ receipt: z.string().default("") }).parse(extractJson(r.text));
    checkReceipt(view, receipt);
    saveAnswer("tooling", key, a);
    return a;
  } finally {
    view.remove();
  }
}

function print(r: Row): void {
  const s = r.state === "approved" ? green("approved") : r.state === "changed" ? red("changed ") : yellow("new     ");
  log.info(`${s}  ${title(r)}  ${dim(plain(r.item.file, 120))}`);
  if (r.answer) {
    log.info(dim(`          ${plain(r.answer.does, 200)}`));
    for (const c of r.answer.can.slice(0, 6)) log.info(dim(`          can: ${plain(c, 160)}`));
    if (r.answer.concern !== "none") log.warn(`${r.answer.concern}: ${plain(r.answer.why, 300)}`);
  }
  if (r.failed) log.warn(`not read by an agent: ${plain(r.failed, 200)}`);
  for (const f of r.flags) log.warn(plain(f, 200));
}

function rowsOf(root: string): { rows: Row[]; approved: Approval[] | null } {
  const { items, findings } = scanAgentTooling(root);
  const approved = readApprovals(root);
  const rows = items.filter(needsApproval).map((item): Row => ({
    item,
    state: approvalState(item, approved ?? []),
    flags: findings.filter((f) => f.file && item.files.includes(f.file)).map((f) => `${f.title} (${f.file}:${f.line ?? 1})`),
  }));
  return { rows, approved };
}

/** `levi tooling`: what the project tells agents to load, and whether somebody approved it. */
export function toolingList(root: string, o: { json?: boolean }): number {
  const { rows, approved } = rowsOf(root);
  const open = rows.filter((r) => r.state !== "approved");
  if (o.json) console.log(JSON.stringify({ inUse: !!approved, items: rows.map((r) => ({ ...r.item, state: r.state, flags: r.flags })) }, null, 2));
  else {
    rows.forEach(print);
    if (!rows.length) log.ok("no skills, MCP servers or hooks in this project");
    else if (!approved) log.info(`\nNothing is approved yet, so changes to these go unnoticed. Start with: ${bold("levi tooling approve")}`);
    else if (open.length) log.info(`\n${open.length} not approved. Look at them with: ${bold("levi tooling approve")}`);
  }
  return approved && open.length ? 2 : 0;
}

export interface ApproveOptions {
  agent: boolean;
  backend?: BackendName;
  yes?: boolean;
}

/** `levi tooling approve`: an agent says what each new or changed item can do, and you decide. */
export async function toolingApprove(root: string, o: ApproveOptions, tty = canAsk()): Promise<number> {
  const { rows, approved } = rowsOf(root);
  const todo = rows.filter((r) => r.state !== "approved");
  // What is gone from the project loses its approval: it has to be looked at when it comes back.
  const kept = (approved ?? []).filter((a) => rows.some((r) => r.state === "approved" && r.item.kind === a.kind && r.item.name === a.name && r.item.file === a.file && r.item.sha256 === a.sha256));
  if (!todo.length && approved && kept.length === approved.length) {
    log.ok(rows.length ? "everything is approved" : "no skills, MCP servers or hooks in this project");
    return 0;
  }
  if (!tty && !o.yes) throw new Error("nothing was approved: this needs a terminal, or --yes for everything without a warning");

  if (o.agent && todo.length) {
    const state = new ProjectState(root);
    const cfg = state.config();
    state.ensure();
    const b = await backendFor("tooling", cfg, { override: o.backend }).catch((e: Error) => {
      if (o.backend) throw e;
      return null;
    });
    if (!b) log.warn("no agent available, so nobody reads these for you: look at the files yourself");
    else {
      log.step(`reading ${Math.min(todo.length, MAX_READ)} item(s)`);
      await mapLimit(todo, 4, async (r) => {
        if (todo.indexOf(r) >= MAX_READ) return void (r.failed = `only ${MAX_READ} are read in one go; approve some and run it again`);
        try {
          r.answer = await readTooling(root, r.item, b, cfg, state);
        } catch (e) {
          r.failed = (e as Error).message.split("\n")[0]!;
        }
      });
    }
  }
  todo.forEach(print);

  // --yes never covers something with a warning.
  const picked = o.yes
    ? todo.filter((r) => !flagged(r))
    : todo.length
      ? await checkbox({
          message: "Approve which? (space selects, enter confirms)",
          choices: todo.map((r) => ({ name: `${title(r)}${flagged(r) ? "  (has a warning)" : ""}`, value: r, checked: false })),
        })
      : [];
  const now = new Date().toISOString();
  const next = [...kept, ...picked.map((r) => ({ kind: r.item.kind, name: r.item.name, file: r.item.file, sha256: r.item.sha256, approvedAt: now }))];
  const abs = confineWrite(root, APPROVALS);
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileNoFollow(abs, approvalsText(next));
  const left = todo.length - picked.length;
  log.ok(`${picked.length} approved, ${next.length} in all. Commit ${APPROVALS}; \`levi scan\` now reports whatever is new or changed.`);
  if (left) log.warn(`${left} left out${o.yes ? " because of a warning: run it in a terminal to decide" : ""}`);
  return left ? 2 : 0;
}
