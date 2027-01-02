import { readFileSync } from "node:fs";
import path from "node:path";
import type { Config, Finding, Ledger, LedgerEntry, ProjectFacts, Severity, Suppressions, ThreatModel } from "../config/schema.js";
import { SEVERITY_ORDER, severityRank } from "../config/schema.js";
import { isSecretFinding } from "../scanners/normalize.js";
import { run } from "../util/exec.js";
import { scoreFindings } from "./cvss.js";

// ---------------------------------------------------------------------------
// Threat-model aware severity
// ---------------------------------------------------------------------------

const shift = (s: Severity, by: number): Severity => {
  const i = SEVERITY_ORDER.indexOf(s);
  return SEVERITY_ORDER[Math.min(SEVERITY_ORDER.length - 1, Math.max(0, i - by))] ?? s;
};

/** Categories that matter more when the code faces the internet. */
const REMOTE_CATEGORIES = /A01|A05|A07|CWE-(79|89|78|77|918|22|352|601|287|862|863|639)\b/;

const lower = (a: Severity, b: Severity): Severity => (severityRank(a) < severityRank(b) ? a : b);

/**
 * The severity of a confirmed finding, from what an attack needs: nothing and no login is high; one or
 * two conditions, or a login, is medium; more, or access to the machine, is low. At most one step below
 * what was claimed, because text in the scanned code may have talked the verifier down. Never above
 * `weighed`, and critical only when it was claimed: exposure alone does not make a finding critical.
 */
export function rateVerified(claimed: Severity, weighed: Severity, v: { preconditions?: string[]; access: NonNullable<LedgerEntry["verification"]>["access"] }): Severity {
  const n = v.preconditions?.length ?? 0;
  const derived: Severity = v.access === "local" || n > 2 ? "low" : v.access === "none" && n === 0 ? "critical" : "medium";
  const most = weighed === "critical" && claimed !== "critical" ? "high" : weighed;
  const rated = lower(most, derived);
  const least = lower(most, shift(claimed, -1));
  return severityRank(rated) < severityRank(least) ? least : rated;
}

/**
 * Deterministic re-weighting by exposure, one step at most, and by what a verifier said an attack
 * needs. It never confirms a finding.
 */
export function weighSeverity(f: Finding & Pick<LedgerEntry, "verification">, project: ProjectFacts | null): Severity {
  const weighed = weighExposure(f, project);
  const v = f.verification;
  if (v?.verdict !== "true_positive" || !v.access || f.category === "malicious-package" || f.knownExploited || isSecretFinding(f)) return weighed;
  return rateVerified(f.scannerSeverity, weighed, { preconditions: v.preconditions, access: v.access });
}

function weighExposure(f: Finding, project: ProjectFacts | null): Severity {
  let sev = f.scannerSeverity;
  if (!project) return sev;
  const tags = [...f.owaspTop10, ...f.cwe].join(" ");
  if (f.category === "malicious-package") return "critical";
  // Attackers already use it, whatever its score or place says.
  if (f.knownExploited) return "critical";
  // Not known, but it serves web requests: rate it as public until someone says otherwise.
  const isPublic = project.exposure === "internet" || (project.exposure === "unknown" && (project.frameworks?.length ?? 0) > 0);
  if (isPublic && REMOTE_CATEGORIES.test(tags)) sev = shift(sev, 1);
  if ((project.exposure === "local-cli" || project.exposure === "library") && REMOTE_CATEGORIES.test(tags)) sev = shift(sev, -1);
  if (f.file && /(^|\/)(tests?|__tests__|spec|fixtures?|examples?|docs?)\//.test(f.file)) sev = shift(sev, -1);
  return sev;
}

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

function globToRegExp(glob: string): RegExp {
  const re = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "\u0000")
    .replace(/\*/g, "[^/]*")
    .replace(/\u0000/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${re}$`);
}

/** An expiry that is not a valid date counts as expired: a typo must not suppress a finding forever. */
export function suppressionExpired(expires: string, now = new Date()): boolean {
  const t = Date.parse(expires);
  return !Number.isFinite(t) || t < now.getTime();
}

export function isSuppressed(f: Finding, s: Suppressions, now = new Date()): string | null {
  for (const sup of s.suppressions) {
    if (sup.expires !== undefined && suppressionExpired(sup.expires, now)) continue;
    const m = sup.match;
    const hit = m === f.fingerprint || (m.startsWith("rule:") && m.slice(5) === f.ruleId) || (m.startsWith("path:") && !!f.file && globToRegExp(m.slice(5)).test(f.file));
    if (hit) return `${sup.reason} (owner: ${sup.owner}${sup.expires ? `, until ${sup.expires}` : ""})`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Owner routing: CODEOWNERS, then git history, then top-level directory
// ---------------------------------------------------------------------------

export async function ownerHint(root: string, file: string | undefined, codeowners?: string): Promise<string | undefined> {
  if (!file) return undefined;
  if (codeowners) {
    try {
      let owner: string | undefined;
      for (const line of readFileSync(path.join(root, codeowners), "utf8").split("\n")) {
        const t = line.trim();
        if (!t || t.startsWith("#")) continue;
        const [pattern, ...owners] = t.split(/\s+/);
        if (!pattern || owners.length === 0) continue;
        let g = pattern.startsWith("/") ? pattern.slice(1) : `**/${pattern}`;
        if (g.endsWith("/")) g += "**";
        if (globToRegExp(g).test(file) || globToRegExp(`${g}/**`).test(file)) owner = `${owners.join(" ")} (CODEOWNERS ${pattern})`;
      }
      if (owner) return owner;
    } catch {
      /* fall through */
    }
  }
  const r = await run("git", ["log", "--format=%an", "-n", "50", "--", file], { cwd: root, timeoutMs: 15_000 });
  if (r.exitCode === 0 && r.stdout.trim()) {
    const counts = new Map<string, number>();
    const names = r.stdout.split("\n").filter(Boolean);
    for (const n of names) counts.set(n, (counts.get(n) ?? 0) + 1);
    const [top, n] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0] ?? [];
    if (top) return `${top} (top committer, ${n}/${names.length} recent commits)`;
  }
  return `component: ${file.split("/")[0]}/`;
}

// ---------------------------------------------------------------------------
// Merge a scan into the ledger
// ---------------------------------------------------------------------------

/** Scanners levi had once. Without this their open findings would fail every scan, with no way to close them. */
const REMOVED_TOOLS = new Set(["cryptogrep"]);

export interface MergeSummary {
  new: number;
  reopened: number;
  fixed: number;
  stillOpen: number;
  suppressed: number;
}

function dueDate(from: Date, sev: Severity, cfg: Config): string {
  const days = cfg.triage.slaDays[sev] ?? 90;
  return new Date(from.getTime() + days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * Lifecycle: open -> triaged -> fixed | false_positive | accepted.
 * A fixed finding that shows up again becomes `reopened`. Findings missing
 * from a full scan are marked fixed. false_positive / accepted stay put.
 */
export async function mergeScan(
  ledger: Ledger,
  findings: Finding[],
  opts: { cfg: Config; project: ProjectFacts | null; suppressions: Suppressions; root: string; completeTools: string[]; missingPacks?: string[]; threatModel?: ThreatModel | null },
): Promise<MergeSummary> {
  const now = new Date();
  const iso = now.toISOString();
  const byFp = new Map(ledger.findings.map((e) => [e.fingerprint, e]));
  const seen = new Set<string>();
  const summary: MergeSummary = { new: 0, reopened: 0, fixed: 0, stillOpen: 0, suppressed: 0 };

  for (const f of findings) {
    seen.add(f.fingerprint);
    f.absorbed.forEach((a) => seen.add(a));
    const suppressed = isSuppressed(f, opts.suppressions, now);
    const existing = byFp.get(f.fingerprint);
    // Without an answer this time, the earlier one stands: a failed download must not lower a rating.
    const knownExploited = f.knownExploited ?? existing?.knownExploited;
    // The verifier's answer stands too, or this scan would undo the rating it led to.
    const severity = weighSeverity({ ...f, knownExploited, verification: existing?.verification }, opts.project);
    if (existing) {
      if (knownExploited && !existing.knownExploited && existing.dueAt) {
        const due = dueDate(now, severity, opts.cfg);
        if (due < existing.dueAt) existing.dueAt = due;
      }
      Object.assign(existing, { ...f, usage: f.usage, ...(knownExploited === undefined ? {} : { knownExploited }), severity, status: existing.status, lastSeen: iso });
      if (existing.status === "fixed") {
        existing.status = "reopened";
        existing.fixedAt = undefined;
        existing.baseline = undefined; // fixed once, back again: a regression, not old debt
        existing.dueAt = dueDate(now, severity, opts.cfg);
        summary.reopened++;
      } else if (existing.status === "open" || existing.status === "triaged" || existing.status === "reopened") {
        summary.stillOpen++;
      }
      if (suppressed) {
        existing.status = "accepted";
        existing.note = suppressed;
      }
      continue;
    }
    const entry: LedgerEntry = {
      ...f,
      severity,
      status: suppressed ? "accepted" : "open",
      note: suppressed ?? undefined,
      firstSeen: iso,
      lastSeen: iso,
      dueAt: suppressed ? undefined : dueDate(now, severity, opts.cfg),
      ownerHint: await ownerHint(opts.root, f.file, opts.project?.codeowners),
    };
    if (suppressed) summary.suppressed++;
    else summary.new++;
    ledger.findings.push(entry);
    byFp.set(entry.fingerprint, entry);
  }

  // Only a scanner that ran cleanly can say its earlier findings are gone.
  const complete = new Set(opts.completeTools);
  {
    for (const e of ledger.findings) {
      if (REMOVED_TOOLS.has(e.tool) && (e.status === "open" || e.status === "triaged" || e.status === "reopened")) {
        e.status = "accepted";
        e.note = `levi no longer runs ${e.tool}, so no scan can check this again; it was not fixed`;
        continue;
      }
      if (seen.has(e.fingerprint) || !complete.has(e.tool)) continue;
      if (e.rulePack && opts.missingPacks?.includes(e.rulePack)) continue;
      if (e.status === "open" || e.status === "triaged" || e.status === "reopened") {
        e.status = "fixed";
        e.fixedAt = iso;
        e.lastSeen = iso;
        summary.fixed++;
      }
    }
  }
  scoreFindings(ledger, opts.project, opts.threatModel ?? null);
  ledger.updatedAt = iso;
  return summary;
}

/** Rates a finding again after it was verified, and moves its deadline along. Returns the old severity when it changed. */
export function rerate(f: LedgerEntry, project: ProjectFacts | null, cfg: Config): Severity | null {
  const before = f.severity;
  const now = weighSeverity(f, project);
  if (now === before) return null;
  f.severity = now;
  if (f.dueAt) {
    // From the day the clock started, which for a reopened finding is not firstSeen.
    const start = Date.parse(f.dueAt) - (cfg.triage.slaDays[before] ?? 90) * 86_400_000;
    f.dueAt = dueDate(new Date(start), now, cfg);
  }
  return before;
}

/** Mark every open finding as baseline (known debt); returns how many were marked. */
export function markBaseline(ledger: Ledger): number {
  let n = 0;
  for (const f of openFindings(ledger)) {
    if (!f.baseline) n++;
    f.baseline = true;
  }
  return n;
}

/** Below this, the agent that reported a finding had not settled it. */
const SURE_ENOUGH = 4;
/** A guess of the agent that read the code, which nobody has checked yet. Listed, and no reason to fail a scan. */
export const onlyGuessed = (f: LedgerEntry): boolean => f.confidence !== undefined && f.confidence < SURE_ENOUGH && !f.verification;

/** Findings that fail a scan: open, at or above the severity, more than a guess, and not baseline unless asked. */
export function failingFindings(ledger: Ledger, minRank: (f: LedgerEntry) => boolean, includeBaseline = false): LedgerEntry[] {
  return openFindings(ledger).filter((f) => minRank(f) && !onlyGuessed(f) && (includeBaseline || !f.baseline));
}

export function openFindings(ledger: Ledger): LedgerEntry[] {
  return ledger.findings.filter((f) => f.status === "open" || f.status === "triaged" || f.status === "reopened");
}

/** Findings an agent can check by reading your code: not those in a package. */
export const needsVerifier = (f: Pick<LedgerEntry, "file" | "packageName">): boolean => !!f.file && !f.packageName;
