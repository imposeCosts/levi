import type { Backend } from "../agents/backend.js";
import { field } from "../agents/parse.js";
import { EXCLUSIONS, threatContext, verifyPrompt, verifySystem } from "../agents/prompts.js";
import { backendFor, backendsFor } from "../agents/router.js";
import { type BackendName, type Config, type LedgerEntry, type Severity, severityRank, VerifiedAccess } from "../config/schema.js";
import type { ProjectState } from "../config/state.js";
import { agentBadge } from "../util/agent-ui.js";
import { log, plain } from "../util/log.js";
import { mapLimit } from "../util/pool.js";
import { parseVector } from "../util/cvss.js";
import { cvssOf, cvssText } from "./cvss.js";
import { needsVerifier, openFindings, rerate } from "./ledger.js";
import { realPlace } from "./reachability.js";

/**
 * Is a finding real? Agents that did not find it try to disprove it. What they say is checked before it
 * counts: a "no" has to name the line or the exclusion that it rests on, and closing a serious finding
 * takes two of them. How bad a confirmed finding is follows from what an attack needs (ledger.ts).
 */

/** Findings checked at the same time. */
const AT_ONCE = 3;
/** This many findings in a row without any answer: the agent or its quota is gone. */
const GIVE_UP = 3;

type Verification = NonNullable<LedgerEntry["verification"]>;
type Verdict = Verification["verdict"];
type Votes = Verification["votes"];
type Detail = Omit<Verification, "verdict" | "votes" | "rationale">;
type Vote = Detail & { says: keyof Votes; confidence: number; rationale: string };

/** One verifier's answer. A "false positive" without a reason that levi can look up counts as unsure. */
export function readVote(text: string, root: string): Vote {
  const verdict = (field(text, "VERDICT") ?? "").toUpperCase();
  const place = (key: string) => {
    const said = field(text, key) ?? "";
    // The place alone, or with words around it: "`src/a.js:2` (the owner check)".
    return realPlace(root, said) ?? realPlace(root, /[^\s`"'(),;]+:\d+/.exec(said)?.[0] ?? "") ?? undefined;
  };
  const exclusion = /^\W*(E\d+)(?!\.\w|[\w/:])/i.exec(field(text, "REFUTED_BY") ?? "")?.[1]?.toUpperCase();
  const refutedBy = exclusion && Object.hasOwn(EXCLUSIONS, exclusion) ? exclusion : place("REFUTED_BY");
  const needs = field(text, "PRECONDITIONS");
  const access = VerifiedAccess.safeParse(/^\W*([a-z]+)/i.exec(field(text, "ACCESS") ?? "")?.[1]?.toLowerCase());
  const cvss = /(?:CVSS:3\.[01]\/)?AV:[A-Z](?:\/[A-Z]{1,3}:[A-Z])+/i.exec(field(text, "CVSS") ?? "")?.[0];
  const no = verdict.startsWith("FALSE");
  return {
    says: verdict.startsWith("TRUE") ? "tp" : no && refutedBy ? "fp" : "unsure",
    confidence: Number(field(text, "CONFIDENCE")) || 0,
    rationale: `${field(text, "RATIONALE") ?? ""}${no && !refutedBy ? " (called a false positive without a line or exclusion that shows it, so not closed)" : ""}`.trim(),
    refutedBy: no ? refutedBy : undefined,
    firstLink: place("FIRST_LINK"),
    cvss: cvss && parseVector(cvss) ? cvss.toUpperCase() : undefined,
    // Both or neither: a rating needs the whole answer.
    ...(needs !== undefined && access.success
      ? {
          access: access.data,
          preconditions: /^\W*(none|n\/a)\b/i.test(needs)
            ? []
            : needs
                .split(";")
                .map((p) => plain(p, 160).trim())
                .filter(Boolean)
                .slice(0, 8),
        }
      : {}),
  };
}

const count = (votes: Vote[]): Votes => ({
  tp: votes.filter((v) => v.says === "tp").length,
  fp: votes.filter((v) => v.says === "fp").length,
  unsure: votes.filter((v) => v.says === "unsure").length,
});

const serious = (f: Pick<LedgerEntry, "severity">) => severityRank(f.severity) >= severityRank("high");

/** Majority decides; a split follows triage.noiseTolerance. A serious finding is closed only by two noes and no yes outweighing them. */
export function verdictOf(f: Pick<LedgerEntry, "severity">, votes: Votes, tolerance: "precision" | "recall"): Verdict {
  const total = votes.tp + votes.fp + votes.unsure;
  if (votes.tp * 2 > total) return "true_positive";
  // Precision drops a split vote, but only one where a verifier actually said false positive:
  // "unsure" alone never closes a finding.
  const no = votes.fp * 2 > total || (tolerance === "precision" && votes.fp > 0 && !serious(f));
  return no && (!serious(f) || votes.fp > 1) ? "false_positive" : "needs_manual_review";
}

export function applyVotes(f: LedgerEntry, votes: Votes, rationale: string, tolerance: "precision" | "recall", detail: Detail = {}): void {
  const verdict = verdictOf(f, votes, tolerance);
  f.verification = { verdict, votes, rationale, ...detail };
  if (verdict === "false_positive") {
    f.status = "false_positive";
    f.note = `verifier: ${rationale}${votes.tp ? " (split vote, dropped under precision policy)" : ""}`;
  } else {
    f.status = "triaged";
    if (verdict === "needs_manual_review") f.note = votes.tp + votes.fp > 0 ? "split verifier vote: needs a manual check" : "the verifier could not tell: needs a manual check";
  }
}

const SIDE: Record<Verdict, keyof Votes> = { true_positive: "tp", false_positive: "fp", needs_manual_review: "unsure" };

/** Asks the verifiers about one finding. The votes, and why some gave none. */
async function ask(
  f: LedgerEntry,
  voters: Backend[],
  run: (b: Backend, f: LedgerEntry) => Promise<Vote>,
  second: (not: BackendName) => Promise<Backend>,
): Promise<{ votes: Vote[]; failures: string[] }> {
  const votes: Vote[] = [];
  const failures: string[] = [];
  const take = (results: PromiseSettledResult<Vote>[]) => {
    for (const r of results) {
      if (r.status === "fulfilled") votes.push(r.value);
      // A verifier that failed to run has not voted.
      else
        failures.push(
          String((r.reason as Error)?.message ?? r.reason)
            .split("\n")[0]!
            .slice(0, 160),
        );
    }
  };
  take(await Promise.allSettled(voters.map((b) => run(b, f))));
  // One "no" is not enough to close a serious finding: ask once more, somebody else where there is one.
  const n = count(votes);
  if (serious(f) && n.fp === 1 && n.tp === 0) take(await Promise.allSettled([second(voters[0]!.name).then((b) => run(b, f))]));
  return { votes, failures };
}

/** Checks open code findings that no agent has checked, most severe and surest first. `only`: these fingerprints. */
export async function verifyFindings(root: string, state: ProjectState, opts: { backend?: BackendName; minSeverity: Severity; only?: ReadonlySet<string> }): Promise<void> {
  const cfg: Config = state.config();
  if (cfg.triage.verifiers === 0) {
    log.info("agent verification off (triage.verifiers: 0 in .levi/config.yaml), so no agent read the code either");
    return;
  }
  const n = cfg.triage.verifiers;
  const ledger = state.ledger();
  const pending = openFindings(ledger)
    .filter((f) => f.status !== "triaged" && !f.verification && needsVerifier(f))
    .filter((f) => severityRank(f.severity) >= severityRank(opts.minSeverity) && (!opts.only || opts.only.has(f.fingerprint)))
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (b.confidence ?? 10) - (a.confidence ?? 10));
  const targets = pending.slice(0, cfg.triage.maxVerify);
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
  const project = state.project();
  const threatModel = state.threatModel();
  const context = threatContext(threatModel, project, state.priorReports().reports);
  const ctx = { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir };
  log.step(
    `verifying ${targets.length} findings with ${n} verifier(s) each via ${[...new Set(voters.map((v) => v.name))].map(agentBadge).join(" + ")}${pending.length > targets.length ? ` (${pending.length - targets.length} more on the next scan)` : ""}`,
  );

  const run = async (b: Backend, f: LedgerEntry) => {
    const r = await b.run({ role: "verify", system: verifySystem(), prompt: verifyPrompt(f, context), ctx, stateRoot: root, label: `vote ${f.fingerprint.slice(0, 16)} ${f.ruleId}` });
    return readVote(r.text, root);
  };
  const second = (not: BackendName) => backendFor("verify", cfg, { override: opts.backend, avoid: [not] });

  let silent = 0;
  let skipped = 0;
  await mapLimit(targets, AT_ONCE, async (f) => {
    if (silent >= GIVE_UP) {
      skipped++;
      return;
    }
    const { votes, failures } = await ask(f, voters, run, second);
    if (!votes.length) {
      silent++;
      // Left unverified, so the next scan tries again.
      log.warn(`  not verified         ${f.file}:${f.line ?? "?"} ${f.ruleId}: ${failures[0] ?? "no answer"} (retried on the next scan)`);
      return;
    }
    silent = 0;
    const tally = count(votes);
    // The reason comes from a verifier that agrees with the outcome, where there is one.
    const side = SIDE[verdictOf(f, tally, cfg.triage.noiseTolerance)];
    const best = votes.toSorted((a, b) => Number(b.says === side) - Number(a.says === side) || b.confidence - a.confidence)[0]!;
    const { says: _says, confidence: _confidence, rationale, ...detail } = best;
    applyVotes(f, tally, rationale, cfg.triage.noiseTolerance, detail);
    const was = rerate(f, project, cfg);
    f.cvss = f.status === "false_positive" ? undefined : cvssOf(f, project, threatModel);
    const score = cvssText(f.cvss);
    log.info(
      `  ${f.verification!.verdict.padEnd(20)} ${f.file}:${f.line ?? "?"} ${f.ruleId} (tp ${tally.tp} / fp ${tally.fp} / ? ${tally.unsure})${was ? `  ${was} → ${f.severity}: ${needs(f.verification!)}` : ""}${score ? `  CVSS ${score}` : ""}`,
    );
  });
  if (skipped) log.warn(`stopped checking: no answer for ${GIVE_UP} findings in a row. ${skipped} more follow on the next scan`);
  state.saveLedger(ledger);
}

const WHO = { none: "no login needed", login: "needs a login", admin: "needs an administrator", local: "needs access to the machine" } as const;

/** What an attack needs, for a person. */
function needs(v: Verification): string {
  return [v.access ? WHO[v.access] : "", ...(v.preconditions ?? [])].filter(Boolean).join("; ");
}
