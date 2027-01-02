import type { Finding, Ledger, LedgerEntry, ProjectFacts, ThreatModel } from "../config/schema.js";
import { isSecretFinding } from "../scanners/normalize.js";
import { baseScore, environmentalScore, type Metrics, parseVector, toVector } from "../util/cvss.js";
import { filesOf, threatsTo } from "./entry-points.js";

/**
 * CVSS 3.1 for findings; the arithmetic is in util/cvss.ts.
 *
 * The base vector describes the vulnerability by itself. It comes from the published advisory, else from
 * the agent that confirmed the finding, else from what is typical for its CWE. The environment comes from
 * the project: who can reach the place, and how much its data matters. levi does the arithmetic, never an
 * agent. The score is information beside levi's own severity, which decides what fails a scan.
 */

type Cvss = NonNullable<LedgerEntry["cvss"]>;
// ---------------------------------------------------------------------------
// The base vector
// ---------------------------------------------------------------------------

/** What is typical for a weakness, where nobody has looked at this one yet. A weakness that is not here gets no score. */
const TYPICAL: Array<[vector: string, cwes: number[]]> = [
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", [74, 77, 78, 89, 94, 95, 98, 502, 917, 1336]], // takes over the server or the database
  ["AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", [434]],
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", [287, 288, 290, 306, 347]], // gets in as somebody else
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", [90, 643, 943]],
  ["AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", [284, 285, 639, 862, 863, 259, 321, 798]], // a user reaches others' data; a secret needs a look at the code
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", [22, 23, 35, 36, 73, 552, 611, 918]],
  ["AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", [295]],
  ["AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", [319, 326, 327, 328, 330, 338, 759, 760, 916]],
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", [400, 674, 770, 1333]],
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", [1321]],
  ["AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", [352]],
  ["AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", [346, 942]],
  ["AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", [384]],
  ["AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", [915]],
  ["AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", [79, 80, 93, 113, 601]],
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", [200, 201, 209, 307, 489, 538]],
  ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", [117]],
  ["AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", [312, 532]],
  ["AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", [614, 1004, 1275]],
];
const BY_CWE = new Map<string, string>(TYPICAL.flatMap(([v, cwes]) => cwes.map((n) => [`CWE-${n}`, v] as const)));

const CI_FILE = /^(\.github|\.gitlab|\.circleci|\.buildkite)\/|(^|\/)(\.gitlab-ci\.ya?ml|Jenkinsfile|azure-pipelines\.ya?ml|bitbucket-pipelines\.yml)$/;
const isSecret = (f: Pick<Finding, "tool" | "ruleId" | "category">) => isSecretFinding(f) || f.category === "secret" || f.ruleId === "app.secret-in-browser";

const PR_OF = { none: "N", login: "L", admin: "H" } as const;

/** The verifier also said who can carry out the attack, which its rating rests on. The vector may not say something else. */
function withAccess(m: Metrics, access: NonNullable<LedgerEntry["verification"]>["access"]): Metrics {
  if (!access) return m;
  return access === "local" ? { ...m, AV: m.AV === "P" ? "P" : "L" } : { ...m, PR: PR_OF[access] };
}

function baseOf(f: LedgerEntry): { m: Metrics; source: Cvss["source"]; why: string } | null {
  const published = f.publishedCvss && parseVector(f.publishedCvss.vector);
  if (published) return { m: published, source: "advisory", why: "base from the advisory" };
  const v = f.verification?.verdict === "true_positive" ? f.verification : undefined;
  const said = v?.cvss ? parseVector(v.cvss) : null;
  // Confirmed and without any harm: that contradicts itself.
  if (said && baseScore(said) > 0) return { m: withAccess(said, v!.access), source: "verifier", why: "base from the agent that confirmed it" };
  // Pipelines and settings of a hosting service: what is typical for a weakness in an app says nothing there.
  if (!isSecret(f) && (CI_FILE.test(f.file ?? "") || (!f.file && !f.packageName))) return null;
  const cwe = f.cwe.find((c) => BY_CWE.has(c)) ?? (isSecret(f) ? "CWE-798" : undefined);
  if (!cwe) return null;
  return { m: withAccess(parseVector(BY_CWE.get(cwe)!)!, v?.access), source: "estimate", why: `estimated: typical for ${cwe}` };
}

// ---------------------------------------------------------------------------
// The environment: who can reach it, and what is behind it
// ---------------------------------------------------------------------------

const REACH = ["internet", "internal", "local"] as const;
const LEVELS = ["low", "medium", "high", "critical", "existential"];
const requirement = (levels: string[]): string | undefined => {
  const most = Math.max(-1, ...levels.map((l) => LEVELS.indexOf(l)));
  return most < 0 ? undefined : most === 0 ? "L" : most === 1 ? "M" : "H";
};

function environment(f: LedgerEntry, base: Metrics, project: ProjectFacts | null, tm: ThreatModel | null): { m: Metrics; why: string[] } {
  const m: Metrics = {};
  const why: string[] = [];
  const places = [f.file, f.verification?.firstLink, ...(f.reachability?.verdict === "reachable" ? f.reachability.path : [])].flatMap((p) => (p ? [p.replace(/:\d+(-\d+)?$/, "")] : []));
  const entries = (tm?.entryPoints ?? []).filter((e) => filesOf(e).some((file) => places.includes(file)));
  const at = entries.length ? `entry point ${entries.map((e) => `"${e.name}"`).join(", ")}` : "";

  // A key in the code or a pipeline is not reached through the app.
  if (!isSecret(f) && !CI_FILE.test(f.file ?? "")) {
    // The most exposed entry point counts, and one that nobody knows about counts as the project does.
    const ofProject = project?.exposure === "local-cli" ? "local" : REACH.find((r) => r === project?.exposure);
    const known = entries.map((e) => (e.reach === "unknown" ? ofProject : e.reach));
    const reach = known.length ? (known.includes(undefined) ? undefined : REACH.find((r) => known.includes(r))) : ofProject;
    if (reach === "internal" && base.AV === "N") {
      m.MAV = "A";
      why.push(`reached only from inside (${at || "project"})`);
      // A package in a local tool can still read hostile data from the network.
    } else if (reach === "local" && !f.packageName && (base.AV === "N" || base.AV === "A")) {
      m.MAV = "L";
      why.push(`reached only on the machine (${at || "project"})`);
    } else if (reach === "internet") why.push(`reachable from the internet (${at || "project"})`);
  }

  const threats = tm && entries.length ? threatsTo(tm, entries) : [];
  const impacts = (...stride: string[]) => threats.filter((t) => t.stride.some((s) => stride.includes(s))).map((t) => t.impact);
  const assets = new Set(entries.flatMap((e) => e.reachableAssets.map((a) => a.trim().toLowerCase())));
  const sensitive = (tm?.assets ?? []).filter((a) => assets.has(a.name.trim().toLowerCase())).map((a) => a.sensitivity);
  const data = project?.dataSensitivity ?? [];
  const has = (...kinds: string[]) => data.some((d) => kinds.includes(d));
  const byProject = {
    CR: has("pii", "financial", "health", "secrets") ? "H" : data.length && data.every((d) => d === "none") ? "L" : undefined,
    IR: has("financial", "health") ? "H" : undefined,
    AR: undefined,
  };
  const byEntry = {
    CR: requirement([...sensitive, ...impacts("information_disclosure", "elevation_of_privilege")]),
    IR: requirement(impacts("tampering", "elevation_of_privilege")),
    AR: requirement(impacts("denial_of_service")),
  };
  for (const [key, harm, name] of [
    ["CR", "C", "confidentiality"],
    ["IR", "I", "integrity"],
    ["AR", "A", "availability"],
  ] as const) {
    const level = byEntry[key] ?? byProject[key];
    // Medium is what the formula assumes, and a requirement counts only for harm that this finding does.
    if (!level || level === "M" || base[harm] === "N") continue;
    m[key] = level;
    why.push(`${name} matters ${level === "H" ? "more" : "less"} here (${byEntry[key] ? at : `data: ${data.join(", ")}`})`);
  }
  return { m, why };
}

/** The CVSS of a finding in this project; undefined when it is no vulnerability that CVSS can describe, or nobody knows enough. */
export function cvssOf(f: LedgerEntry, project: ProjectFacts | null, tm: ThreatModel | null): Cvss | undefined {
  if (f.category === "malicious-package") return undefined;
  const base = baseOf(f);
  if (!base) {
    const p = f.publishedCvss;
    return p?.score === undefined ? undefined : { vector: p.vector, score: p.score, base: p.score, source: "advisory", why: ["as published; not adjusted to this project"] };
  }
  const env = environment(f, base.m, project, tm);
  const all = { ...base.m, ...env.m };
  return { vector: toVector(all), score: environmentalScore(all), base: baseScore(base.m), source: base.source, why: [base.why, ...env.why] };
}

/** Scores every open finding again: the project or the threat model can have changed. */
export function scoreFindings(ledger: Ledger, project: ProjectFacts | null, tm: ThreatModel | null): void {
  for (const f of ledger.findings) if (f.status === "open" || f.status === "triaged" || f.status === "reopened") f.cvss = cvssOf(f, project, tm);
}

/** "8.1", "8.1 (base 9.8)", with "~" before an estimate. */
export function cvssText(c: Cvss | undefined): string | undefined {
  return c && `${c.source === "estimate" ? "~" : ""}${c.score.toFixed(1)}${c.score === c.base ? "" : ` (base ${c.base.toFixed(1)})`}`;
}
