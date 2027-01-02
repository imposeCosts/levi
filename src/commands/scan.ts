import path from "node:path";
import { inActions, stepSummary, toSarif, writeStepSummary } from "../ci/github-output.js";
import { code } from "../git/pr.js";
import { writeFileNoFollow } from "../util/paths.js";
import type { BackendName, LedgerEntry, Severity } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { runStamp } from "../git/worktree.js";
import { ledgerReport } from "../report/markdown.js";
import { scanRepo } from "../scanners/run.js";
import { hunt, recheckHunted } from "../triage/hunt.js";
import { tryNewFindings } from "../triage/browser.js";
import { checkReachability } from "../triage/reachability.js";
import { failingFindings, markBaseline, mergeScan, openFindings } from "../triage/ledger.js";
import { verifyFindings } from "../triage/verify.js";
import { log } from "../util/log.js";

export interface ScanOptions {
  /** Default true; false with --no-verify. */
  verify?: boolean;
  backend?: BackendName;
  minSeverity: Severity;
  /** Default true; false with --no-hunt: agents check what scanners report, and do not read the code. */
  hunt?: boolean;
  /** Agents read all code again, without a limit on batches. */
  readAll?: boolean;
  /** How often agents read each file. Default: triage.hunt.passes. */
  passes?: number;
  /** Agents read only this file or directory, or what has to do with these words. */
  focus?: string;
  /** Also look for secrets in every commit. */
  history?: boolean;
  /** Built images to look into as well. */
  image?: string[];
  json?: boolean;
  /** Compare with this commit and report only what was added (see scan-since.ts). */
  since?: string;
  /** Also write the findings that count to this file, as SARIF. */
  sarif?: string;
  /** Mark everything open now as baseline: later scans fail only on new findings. */
  baseline?: boolean;
  /** Count baseline findings in the exit code too. */
  includeBaseline?: boolean;
}

export async function scan(root: string, opts: ScanOptions): Promise<number> {
  if (opts.since) return (await import("./scan-since.js")).scanSince(root, opts.since, opts);
  return (await runScan(root, opts)).exitCode;
}

export function writeSarif(file: string, findings: LedgerEntry[]): void {
  const { sarif, left } = toSarif(findings);
  writeFileNoFollow(path.resolve(file), `${JSON.stringify(sarif, null, 2)}\n`);
  log.ok(`SARIF: ${file}${left ? ` (without ${left} finding(s) that are in no file)` : ""}`);
}

/** `scan`, returning what ran as well as the exit code (used by `secure`). */
export async function runScan(root: string, opts: ScanOptions): Promise<{ exitCode: number; ran: string[]; skipped: string[] }> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first");
  const cfg = state.config();
  const project = state.project();

  log.step("scanning (SAST, secrets, dependencies, IaC)");
  const outcome = await scanRepo(root, cfg, state.workDir, { history: opts.history, images: opts.image });
  for (const s of outcome.skipped) log.warn(`skipped ${s.scanner}: ${s.reason}`);
  log.ok(`ran ${outcome.ran.join(", ") || "nothing"}: ${outcome.findings.length} findings after dedupe`);

  // The scanners' findings are leads for the agents. No findings, or no scanner at all, stops nobody from reading.
  const agentsOn = opts.verify !== false && cfg.triage.verifiers > 0;
  const hunted =
    agentsOn && opts.hunt !== false && cfg.triage.hunt.enabled ? await hunt(root, state, outcome.findings, { backend: opts.backend, all: opts.readAll, passes: opts.passes, focus: opts.focus }) : null;

  const ledger = state.ledger();
  const summary = await mergeScan(ledger, [...outcome.findings, ...(hunted?.findings ?? [])], {
    cfg,
    project,
    suppressions: state.suppressions(),
    root,
    completeTools: outcome.completeTools,
    threatModel: state.threatModel(),
    missingPacks: outcome.missingPacks,
  });
  log.ok(`ledger: ${summary.new} new, ${summary.reopened} reopened, ${summary.fixed} fixed, ${summary.stillOpen} still open, ${summary.suppressed} suppressed`);

  if (opts.baseline) {
    const n = markBaseline(ledger);
    log.ok(`baseline: ${n} open finding(s) recorded as known debt; from now on scans fail only on new findings (--include-baseline to count them)`);
  }
  state.saveLedger(ledger);
  hunted?.commit();

  // On by default: skipped with --no-verify, or triage.verifiers: 0 in config.
  if (opts.verify !== false) {
    if (agentsOn) await recheckHunted(root, state, opts);
    await verifyFindings(root, state, opts);
    await checkReachability(root, state, opts);
    if (agentsOn) await tryNewFindings(root, state, opts);
  } else log.info("no agent read the code or checked the findings (--no-verify)");

  const final = state.ledger();
  const reportPath = state.writeReport(`scan-${runStamp()}.md`, ledgerReport(final, `levi scan — ${project.name}`));
  log.ok(`report: ${reportPath}`);

  const open = failingFindings(final, (f) => severityRank(f.severity) >= severityRank(opts.minSeverity), opts.includeBaseline);
  const inBaseline = openFindings(final).filter((f) => f.baseline).length;
  if (inBaseline && !opts.includeBaseline) log.info(`${inBaseline} baseline finding(s) not counted in the exit code`);
  if (opts.json) console.log(JSON.stringify(open, null, 2));
  if (opts.sarif) writeSarif(opts.sarif, open);
  if (inActions())
    writeStepSummary(
      stepSummary(
        open.length ? `levi: ${open.length} open finding${open.length === 1 ? "" : "s"}` : "levi: no open findings",
        open,
        outcome.skipped.map((s) => `Not checked by ${code(s.scanner)}: ${code(s.reason)}`),
      ),
    );
  return { exitCode: open.length > 0 ? 2 : 0, ran: [...outcome.ran, ...(hunted?.read ? ["agents reading the code"] : [])], skipped: outcome.skipped.map((s) => s.scanner) };
}
