import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { annotations, headline, inActions, stepSummary, writeStepSummary } from "../ci/github-output.js";
import { type LedgerEntry, type Severity, severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { code } from "../git/pr.js";
import { detachedWorktree, removeWorktree } from "../git/worktree.js";
import { scanRepo } from "../scanners/run.js";
import { mergeScan, openFindings } from "../triage/ledger.js";
import { run } from "../util/exec.js";
import { isNamedRules } from "../scanners/rules.js";
import { bold, log, printRaw } from "../util/log.js";
import { writeSarif } from "./scan.js";

/** Files that tell a scanner what to leave out. A change to one can hide a finding. */
const SCANNER_CONFIG =
  /(^|\/)(\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|\.semgrep\.ya?ml|osv-scanner\.toml|\.trivyignore(\.ya?ml)?|trivy\.ya?ml|\.?zizmor\.ya?ml|\.gitignore)$|^\.levi\/(config|suppressions|dep-policy)\.yaml$|^\.levi\/(findings|agent-tooling\.lock)\.json$/;

async function git(root: string, args: string[]): Promise<string> {
  const r = await run("git", args, { cwd: root, timeoutMs: 60_000, quiet: true });
  if (r.exitCode !== 0) throw new Error(`git ${args[0]} failed: ${r.stderr.trim().slice(0, 300)}`);
  return r.stdout;
}

/** Whether these lines of `file` were added or changed since `start`. */
async function changedAt(root: string, start: string, f: LedgerEntry): Promise<boolean> {
  if ((await run("git", ["cat-file", "-e", `${start}:./${f.file}`], { cwd: root, timeoutMs: 30_000, quiet: true })).exitCode !== 0) return true; // a new file
  if (!f.line) return true;
  const diff = await git(root, ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", start, "--", `:(literal)${f.file}`]);
  return [...diff.matchAll(/^@@ -\S+ \+(\d+)(?:,(\d+))? @@/gm)].some((m) => {
    const from = Number(m[1]);
    const n = m[2] === undefined ? 1 : Number(m[2]);
    return n > 0 && f.line! < from + n && (f.endLine ?? f.line!) >= from;
  });
}

/**
 * `levi scan --since <base>`: scan the code as it is and as it was where the branch started, and
 * report only what was added. Settings, accepted risks and earlier verdicts are read from the base:
 * a pull request must not be able to loosen its own check. Runs no agent and keeps no record.
 */
export async function scanSince(root: string, baseRef: string, opts: { minSeverity: Severity; json?: boolean; sarif?: string }): Promise<number> {
  if ((await git(root, ["rev-parse", "--show-prefix"])).trim()) throw new Error("--since works in the top directory of the repository");
  const ref = await run("git", ["rev-parse", "--verify", "--quiet", "--end-of-options", `${baseRef}^{commit}`], { cwd: root, timeoutMs: 30_000, quiet: true });
  if (ref.exitCode !== 0) throw new Error(`"${baseRef}" is not a commit here. In CI, fetch it first (actions/checkout with fetch-depth: 0).`);
  const mb = await run("git", ["merge-base", ref.stdout.trim(), "HEAD"], { cwd: root, timeoutMs: 30_000, quiet: true });
  if (mb.exitCode !== 0) throw new Error(`no common ancestor with ${baseRef}: is this a shallow clone? (actions/checkout with fetch-depth: 0)`);
  const start = mb.stdout.trim();

  const state = new ProjectState(root);
  mkdirSync(state.workDir, { recursive: true });
  const wt = await detachedWorktree(root, state.workDir, start);
  try {
    const base = new ProjectState(wt.path);
    if (!base.exists()) log.info(`no .levi/ at ${start.slice(0, 10)}: using levi's defaults and your own settings`);
    const cfg = base.config();
    // Rule files of the repository, too, as they were.
    cfg.scanners.rules = cfg.scanners.rules.map((r) => (!path.isAbsolute(r) && !isNamedRules(r) && existsSync(path.join(wt.path, r)) ? path.join(wt.path, r) : r));
    const project = base.exists() ? base.project() : null;
    log.step(`scanning ${start.slice(0, 10)}, where this branch started`);
    const before = await scanRepo(wt.path, cfg, state.workDir);
    log.step("scanning the code as it is now");
    const after = await scanRepo(root, cfg, state.workDir, { approvalsFrom: wt.path });

    const known = new Set(before.findings.flatMap((f) => [f.fingerprint, ...f.absorbed]));
    const ledger = base.ledger();
    await mergeScan(ledger, after.findings, { cfg, project, suppressions: base.suppressions(), root, completeTools: [], threatModel: base.exists() ? base.threatModel() : null });
    const now = new Set(after.findings.map((f) => f.fingerprint));
    const added: LedgerEntry[] = [];
    for (const f of openFindings(ledger)) {
      if (!now.has(f.fingerprint) || known.has(f.fingerprint) || f.absorbed.some((a) => known.has(a))) continue;
      // A secret is known by its line, never its text, so one that only moved looks new.
      if (f.tool === "gitleaks" && f.file && !(await changedAt(root, start, f))) continue;
      added.push(f);
    }
    added.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
    const failing = added.filter((f) => severityRank(f.severity) >= severityRank(opts.minSeverity));

    const lost = before.ran.filter((s) => !after.ran.includes(s));
    const notes = after.skipped.map((s) => `Not checked by ${code(s.scanner)}: ${code(s.reason)}`);
    const changed = (await git(root, ["diff", "--name-only", "-z", "--no-renames", start, "--"])).split("\0").filter((f) => SCANNER_CONFIG.test(f));
    if (changed.length)
      notes.push(
        `This change also edits files that can hide findings, so read them: ${changed
          .slice(0, 10)
          .map((f) => code(f))
          .join(", ")}`,
      );
    if (lost.length) notes.push(`**Failed**: ${lost.map((s) => code(s)).join(", ")} ran on the base but not on this change`);

    if (opts.sarif) writeSarif(opts.sarif, failing);
    const heading = failing.length
      ? `levi: ${failing.length} new finding${failing.length === 1 ? "" : "s"}`
      : lost.length || !after.ran.length
        ? "levi: the check did not finish"
        : "levi: no new findings";
    writeStepSummary(stepSummary(heading, failing, notes));
    if (inActions()) annotations(failing).forEach(printRaw);
    if (opts.json) console.log(JSON.stringify(failing, null, 2));
    for (const f of failing) log.warn(`${bold(f.severity)}  ${f.file ? `${f.file}:${f.line ?? 1}  ` : ""}${headline(f)}`);
    for (const n of notes) log.warn(n);
    if (lost.length || !after.ran.length) {
      log.error("the check did not finish, so it does not count as passed");
      return 1;
    }
    log.info(`${added.length} added since ${start.slice(0, 10)}, ${failing.length} at or above ${opts.minSeverity}; ${before.findings.length} were already there`);
    return failing.length ? 2 : 0;
  } finally {
    await removeWorktree(root, wt, false);
  }
}
