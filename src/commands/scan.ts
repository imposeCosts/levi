import path from "node:path";
import { inActions, stepSummary, toSarif, writeStepSummary } from "../ci/github-output.js";
import { code } from "../git/pr.js";
import { writeFileNoFollow } from "../util/paths.js";
import type { Backend } from "../agents/backend.js";
import { backendsFor } from "../agents/router.js";
import { field } from "../agents/parse.js";
import { threatContext, verifyPrompt, verifySystem } from "../agents/prompts.js";
import type { BackendName, LedgerEntry, Severity } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { decisionSettings } from "../decisions/client.js";
import { dropStaleEstimates, estimateFindings } from "../decisions/scan.js";
import { runStamp } from "../git/worktree.js";
import { ledgerReport, riskSection } from "../report/markdown.js";
import { scanRepo } from "../scanners/run.js";
import { hunt, recheckHunted } from "../triage/hunt.js";
import { checkReachability } from "../triage/reachability.js";
import { failingFindings, markBaseline, mergeScan, openFindings } from "../triage/ledger.js";
import { agentBadge } from "../util/agent-ui.js";
import { log } from "../util/log.js";

/** Cap per scan so a first scan of a large repo doesn't start hundreds of agents. */
const MAX_VERIFY_PER_SCAN = 25;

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
  const hunted = agentsOn && opts.hunt !== false && cfg.triage.hunt.enabled ? await hunt(root, state, outcome.findings, { backend: opts.backend, all: opts.readAll, passes: opts.passes }) : null;

  const ledger = state.ledger();
  const summary = await mergeScan(ledger, [...outcome.findings, ...(hunted?.findings ?? [])], {
    cfg,
    project,
    suppressions: state.suppressions(),
    root,
    completeTools: outcome.completeTools,
    missingPacks: outcome.missingPacks,
  });
  log.ok(`ledger: ${summary.new} new, ${summary.reopened} reopened, ${summary.fixed} fixed, ${summary.stillOpen} still open, ${summary.suppressed} suppressed`);

  if (opts.baseline) {
    const n = markBaseline(ledger);
    log.ok(`baseline: ${n} open finding(s) recorded as known debt; from now on scans fail only on new findings (--include-baseline to count them)`);
  }
  dropStaleEstimates(root, ledger.findings);
  state.saveLedger(ledger);
  hunted?.commit();
  if (opts.verify !== false && decisionSettings()) {
    await estimateFindings(
      root,
      openFindings(ledger).filter((f) => severityRank(f.severity) >= severityRank(opts.minSeverity)),
    );
    state.saveLedger(ledger);
  }

  // On by default: skipped with --no-verify, or triage.verifiers: 0 in config.
  if (opts.verify !== false) {
    if (agentsOn) await recheckHunted(root, state, opts);
    await verifyFindings(root, state, opts);
    await checkReachability(root, state, opts);
  } else log.info("no agent read the code or checked the findings (--no-verify)");

  const final = state.ledger();
  const reportPath = state.writeReport(`scan-${runStamp()}.md`, ledgerReport(final, `levi scan — ${project.name}`, riskSection(hunted?.risk ?? [])));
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

/**
 * N independent skeptical verifiers per finding; majority vote decides.
 * Split votes follow triage.noiseTolerance (precision drops, recall keeps).
 */
async function verifyFindings(root: string, state: ProjectState, opts: ScanOptions): Promise<void> {
  const cfg = state.config();
  if (cfg.triage.verifiers === 0) {
    log.info("agent verification off (triage.verifiers: 0 in .levi/config.yaml), so no agent read the code either");
    return;
  }
  const n = cfg.triage.verifiers;
  const ledger = state.ledger();
  // Within a severity only, and what has no estimate in the middle.
  const byEstimate = decisionSettings()?.order === true;
  const likely = (f: LedgerEntry) => f.estimate?.p ?? 0.5;
  const pending = openFindings(ledger)
    .filter((f) => f.status !== "triaged" && !f.verification && f.file && !f.packageName)
    .filter((f) => severityRank(f.severity) >= severityRank(opts.minSeverity))
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (byEstimate ? likely(b) - likely(a) : 0));
  const targets = pending.slice(0, MAX_VERIFY_PER_SCAN);
  if (targets.length === 0) {
    log.info("no new code findings to verify");
    return;
  }

  let voters: Backend[];
  try {
    voters = await backendsFor("verify", cfg, n, { override: opts.backend });
  } catch (e) {
    // An explicit --backend that is unusable is an error; with no backend at all the scan still counts.
    if (opts.backend) throw e;
    const why = (e as Error).message.replace(/:?\s*\n\s*/g, "; ").replace(/^no agent backend available; /, "");
    log.warn(`findings not verified: no agent backend available (${why}). See \`levi doctor\`; --no-verify silences this.`);
    return;
  }
  const context = threatContext(state.threatModel(), state.project(), state.priorReports().reports);
  log.step(
    `verifying ${targets.length} findings with ${n} verifier(s) each via ${[...new Set(voters.map((v) => v.name))].map(agentBadge).join(" + ")}${pending.length > targets.length ? ` (${pending.length - targets.length} more on the next scan)` : ""}`,
  );

  for (const f of targets) {
    const votes = { tp: 0, fp: 0, unsure: 0 };
    let best = { conf: -1, rationale: "" };
    const results = await Promise.allSettled(
      Array.from({ length: n }, (_, i) =>
        voters[i % voters.length]!.run({
          role: "verify",
          system: verifySystem(),
          prompt: verifyPrompt(f, context),
          ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
          stateRoot: root,
          label: `vote ${f.fingerprint.slice(0, 16)} ${f.ruleId}`,
        }),
      ),
    );
    const failures: string[] = [];
    for (const r of results) {
      if (r.status === "rejected") {
        // A verifier that failed to run has not voted.
        failures.push(
          String((r.reason as Error)?.message ?? r.reason)
            .split("\n")[0]!
            .slice(0, 160),
        );
        continue;
      }
      const verdict = (field(r.value.text, "VERDICT") ?? "").toUpperCase();
      const conf = Number(field(r.value.text, "CONFIDENCE") ?? "0");
      if (verdict.startsWith("TRUE")) votes.tp++;
      else if (verdict.startsWith("FALSE")) votes.fp++;
      else votes.unsure++;
      if (conf > best.conf) best = { conf, rationale: field(r.value.text, "RATIONALE") ?? "" };
    }
    if (votes.tp + votes.fp + votes.unsure === 0) {
      // No verifier answered: leave the finding unverified so the next scan tries again.
      log.warn(`  not verified         ${f.file}:${f.line} ${f.ruleId}: ${failures[0] ?? "no answer"} (retried on the next scan)`);
      continue;
    }
    applyVotes(f, votes, best.rationale, cfg.triage.noiseTolerance);
    log.info(`  ${f.verification?.verdict.padEnd(20)} ${f.file}:${f.line} ${f.ruleId} (tp ${votes.tp} / fp ${votes.fp} / ? ${votes.unsure})`);
  }
  state.saveLedger(ledger);
}

export function applyVotes(f: LedgerEntry, votes: { tp: number; fp: number; unsure: number }, rationale: string, tolerance: "precision" | "recall"): void {
  const total = votes.tp + votes.fp + votes.unsure;
  let verdict: "true_positive" | "false_positive" | "needs_manual_review";
  if (votes.tp * 2 > total) verdict = "true_positive";
  else if (votes.fp * 2 > total) verdict = "false_positive";
  // Precision drops a split vote, but only one where a verifier actually said false positive:
  // "unsure" alone never closes a finding.
  else verdict = tolerance === "precision" && votes.fp > 0 ? "false_positive" : "needs_manual_review";
  f.verification = { verdict, votes, rationale };
  if (verdict === "false_positive") {
    f.status = "false_positive";
    f.note = `verifier: ${rationale}${votes.tp ? " (split vote, dropped under precision policy)" : ""}`;
  } else {
    f.status = "triaged";
    if (verdict === "needs_manual_review") f.note = "split verifier vote: needs a manual check";
  }
}
