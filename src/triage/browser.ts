import { z } from "zod";
import type { Backend } from "../agents/backend.js";
import { extractJson } from "../agents/parse.js";
import { browserPrompt, browserSystem, type PatchToAttack, threatContext } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import { browserUnavailable, withApp } from "../browser/app.js";
import type { Page } from "../browser/chrome.js";
import { play, Proof, wrongEvidence } from "../browser/script.js";
import type { BackendName, LedgerEntry } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import type { ProjectState } from "../config/state.js";
import { detachedWorktree, headOf, isDirty, removeWorktree } from "../git/worktree.js";
import type { ToolContext } from "../tools/registry.js";
import { agentBadge } from "../util/agent-ui.js";
import { log, plain } from "../util/log.js";
import { wrapUntrusted } from "../util/untrusted.js";
import { openFindings } from "./ledger.js";

/**
 * Does the vulnerability really work in a browser? An agent reads the code and writes an exploit and a
 * normal use of the same page; levi carries both out. It counts only when the exploit shows its evidence
 * and normal use works without showing it. After a fix the same script has to come out the other way.
 * "Not shown" is no proof of anything: it never closes a finding or lowers its severity.
 */

/** Rounds in which the agent may correct its script. */
const ROUNDS = 4;

/** Kinds that somebody can cause and see through a page. */
const VISIBLE = new Set([22, 23, 73, 78, 79, 80, 89, 94, 200, 284, 285, 287, 306, 352, 425, 434, 601, 639, 862, 863, 915, 918, 1336].map((n) => `CWE-${n}`));
export const inBrowser = (f: Pick<LedgerEntry, "cwe" | "file" | "packageName">): boolean => !!f.file && !f.packageName && f.cwe.some((c) => VISIBLE.has(c));

const Answer = z.union([z.object({ testable: z.literal(false), why: z.string().default(""), suspected: z.string().optional() }), Proof.extend({ testable: z.literal(true) })]);

export type Shown = { proof: Proof; why: string } | { proof: null; why: string; suspected?: string };

export interface BrowserAgent {
  backend: Backend;
  ctx: ToolContext;
  stateRoot: string;
  context: string;
}

/** Lets the agent try, also to get past a `patch`. `proof` is a script that levi has seen working. */
export async function prove(page: Page, f: LedgerEntry, a: BrowserAgent, patch?: PatchToAttack): Promise<Shown> {
  let feedback = "";
  let why = "";
  for (let round = 1; round <= ROUNDS; round++) {
    const r = await a.backend.run({
      role: "browser",
      system: browserSystem(),
      prompt: browserPrompt(f, a.context, feedback, patch),
      ctx: a.ctx,
      stateRoot: a.stateRoot,
      label: `${patch ? "attack in the " : ""}browser ${f.fingerprint.slice(0, 16)} ${f.ruleId} round ${round}`,
    });
    let answer: z.infer<typeof Answer>;
    try {
      answer = Answer.parse(extractJson(r.text));
    } catch (e) {
      why = "the agent's script could not be read";
      feedback = `Your answer was not in the format asked for: ${(e as Error).message.slice(0, 600)}`;
      continue;
    }
    if (!answer.testable)
      return { proof: null, why: plain(answer.why, 300) || "the agent sees no way to test it in a browser", ...(answer.suspected?.trim() ? { suspected: plain(answer.suspected, 600) } : {}) };
    const { exploit, normal } = answer;
    const wrong = wrongEvidence(f.cwe, exploit.evidence);
    if (wrong) {
      why = wrong;
      feedback = `Your script was not run: ${wrong}.`;
      continue;
    }
    const bad = await play(page, exploit.steps, exploit.evidence);
    const good = await play(page, normal.steps, exploit.evidence, normal.expect);
    if (bad.evidence && good.expected && !good.evidence && !good.failed) return { proof: { exploit, normal }, why: "the exploit worked in the browser, and normal use did not show the same" };
    why = !bad.evidence ? "the exploit did not show its evidence" : good.evidence ? "normal use shows the same as the exploit" : "normal use did not work";
    feedback = `Your script: ${JSON.stringify({ exploit, normal })}\nResult: ${why}.\n\nThe exploit:\n${wrapUntrusted(bad.told, "browser")}\n\nNormal use:\n${wrapUntrusted(good.told, "browser")}`;
  }
  return { proof: null, why };
}

/** Plays a proven script on changed code. Null when the exploit is gone and normal use works, else what is wrong. */
export async function replay(page: Page, { exploit, normal }: Proof): Promise<string | null> {
  const bad = await play(page, exploit.steps, exploit.evidence);
  if (bad.evidence) return `In a browser the exploit still works with your change. Its steps: ${JSON.stringify(exploit.steps)}`;
  const good = await play(page, normal.steps, exploit.evidence, normal.expect);
  if (good.evidence) return "In a browser, normal use now shows what the exploit showed.";
  if (good.failed || !good.expected)
    return `The exploit is gone, but normal use of the page no longer works in a browser${good.failed ? ` (${plain(good.failed, 200)})` : ""}: ${JSON.stringify(normal.expect)} was expected after ${JSON.stringify(normal.steps)}`;
  return null;
}

/** `levi validate`, and part of `levi scan` when `browser.start` is set. Returns how many could be shown, or null when it did not run. */
export async function validateFindings(root: string, state: ProjectState, targets: LedgerEntry[], opts: { backend?: BackendName }): Promise<number | null> {
  const cfg = state.config();
  const no = await browserUnavailable(root, cfg);
  if (no) {
    log.warn(`not tried in a browser: ${no}`);
    return null;
  }
  const backend = await backendFor("browser", cfg, { override: opts.backend });
  const ledger = state.ledger();
  const wt = await detachedWorktree(root, state.workDir, await headOf(root));
  if (await isDirty(root)) log.warn("the browser check uses your last commit, without your uncommitted changes");
  log.step(`trying ${targets.length} finding(s) in a browser with ${agentBadge(backend.name)}`);
  const a: BrowserAgent = {
    backend,
    ctx: { root: wt.path, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
    stateRoot: root,
    context: threatContext(state.threatModel(), state.project(), state.priorReports().reports),
  };
  let shown = 0;
  try {
    await withApp(wt.path, cfg, async (page) => {
      for (const t of targets) {
        const f = ledger.findings.find((x) => x.fingerprint === t.fingerprint);
        if (!f) continue;
        try {
          const r = await prove(page, f, a);
          if (r.proof) shown++;
          f.browser = { verdict: r.proof ? "shown" : "not-shown", why: r.why.slice(0, 600), at: new Date().toISOString().slice(0, 10), head: wt.base.slice(0, 12) };
          log.info(`  ${(r.proof ? "shown" : "not shown").padEnd(10)} ${f.file}:${f.line ?? "?"} ${f.ruleId}  ${plain(r.why, 200)}`);
        } catch (e) {
          log.warn(`  not tried  ${f.file}:${f.line ?? "?"} ${f.ruleId}: ${plain((e as Error).message, 200)}`);
        }
      }
    });
  } catch (e) {
    log.warn(`not tried in a browser: ${plain((e as Error).message, 400)}`);
    return null;
  } finally {
    await removeWorktree(root, wt, false);
    state.saveLedger(ledger);
  }
  return shown;
}

/** For `levi scan`: findings of high severity that were not tried yet. */
export async function tryNewFindings(root: string, state: ProjectState, opts: { backend?: BackendName }): Promise<void> {
  const { start, maxFindings } = state.config().browser;
  if (!start?.length) return;
  const targets = openFindings(state.ledger())
    .filter((f) => inBrowser(f) && !f.browser && severityRank(f.severity) >= severityRank("high"))
    .sort((x, y) => severityRank(y.severity) - severityRank(x.severity))
    .slice(0, maxFindings);
  if (!targets.length) return;
  try {
    await validateFindings(root, state, targets, opts);
  } catch (e) {
    if (opts.backend) throw e;
    log.warn(`not tried in a browser: ${plain((e as Error).message, 200)}`);
  }
}

export function browserText(f: Pick<LedgerEntry, "browser">): string | undefined {
  return f.browser?.verdict === "shown" ? `shown in a browser on ${f.browser.at}` : undefined;
}
