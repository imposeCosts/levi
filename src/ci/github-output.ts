import { appendFileSync } from "node:fs";
import type { LedgerEntry } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { code } from "../git/pr.js";
import { isSecretFinding, otherPlace } from "../scanners/normalize.js";
import { cvssText } from "../triage/cvss.js";
import { VERSION } from "../util/version.js";

/**
 * Findings for other programs: SARIF for GitHub's Security tab, and the summary and marks that
 * GitHub Actions shows on a run. Titles and paths come from the repository or a scanner, so they
 * are escaped for the place they go to. No code is quoted anywhere: a snippet could hold a secret.
 */

/** gitleaks titles are search patterns; its message names the kind of secret. */
export const headline = (f: LedgerEntry): string => (isSecretFinding(f) ? f.message : f.title);

const SCORE = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "0.0" } as const;
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" } as const;

/** Findings without a file (repository settings, git history) have no place in SARIF: `left` counts them. */
export function toSarif(findings: LedgerEntry[]): { sarif: object; left: number } {
  const placed = findings.filter((f) => f.file);
  const rules = new Map<string, { index: number; worst: LedgerEntry }>();
  for (const f of placed) {
    const r = rules.get(f.ruleId);
    if (!r) rules.set(f.ruleId, { index: rules.size, worst: f });
    else if (severityRank(f.severity) > severityRank(r.worst.severity)) r.worst = f;
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "levi",
            semanticVersion: VERSION,
            rules: [...rules].map(([id, { worst }]) => ({
              id,
              shortDescription: { text: headline(worst).slice(0, 1000) },
              ...(worst.helpUri && /^https?:\/\//.test(worst.helpUri) ? { helpUri: worst.helpUri } : {}),
              // GitHub takes the severity from the rule, so the worst finding decides.
              properties: { "security-severity": SCORE[worst.severity], tags: ["security", ...worst.cwe.map((c) => `external/cwe/${c.toLowerCase()}`)] },
            })),
          },
        },
        results: placed.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: rules.get(f.ruleId)!.index,
          level: LEVEL[f.severity],
          message: { text: f.message || f.title },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file!.split("/").map(encodeURIComponent).join("/") },
                region: { startLine: Math.max(1, f.line ?? 1), ...(f.endLine && f.endLine >= (f.line ?? 1) ? { endLine: f.endLine } : {}) },
              },
            },
          ],
          partialFingerprints: { "levi/v1": f.fingerprint },
          ...(f.cvss ? { properties: { cvss: f.cvss } } : {}),
        })),
      },
    ],
  };
  return { sarif, left: findings.length - placed.length };
}

const data = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const property = (s: string) => data(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

/** GitHub shows ten marks of a kind per step; more would only be dropped. */
const MAX_MARKS = 10;

/** `::error file=…::` lines: GitHub shows them beside the code of a pull request. */
export function annotations(findings: LedgerEntry[]): string[] {
  const out: string[] = [];
  for (const kind of ["error", "warning"] as const) {
    const of = findings.filter((f) => f.file && (LEVEL[f.severity] === "error" ? "error" : "warning") === kind);
    for (const f of of.slice(0, MAX_MARKS)) out.push(`::${kind} file=${property(f.file!)},line=${f.line ?? 1},title=${property(`levi: ${f.severity}`)}::${data(headline(f).slice(0, 500))}`);
  }
  return out;
}

const MAX_ROWS = 25;

export function stepSummary(heading: string, findings: LedgerEntry[], notes: string[]): string {
  const place = (f: LedgerEntry) => (f.packageName ? `${f.packageName}@${f.packageVersion ?? "?"}` : f.file ? `${f.file}:${f.line ?? 1}` : (otherPlace(f) ?? "?"));
  const cell = (s: string) => code(s).replace(/\|/g, "\\|");
  return [
    `## ${heading}`,
    "",
    ...(findings.length
      ? [
          "| severity | finding | where |",
          "|---|---|---|",
          ...findings.slice(0, MAX_ROWS).map((f) => `| ${f.severity}${f.cvss ? ` (CVSS ${cvssText(f.cvss)})` : ""} | ${cell(headline(f))} | ${cell(place(f))} |`),
        ]
      : []),
    ...(findings.length > MAX_ROWS ? ["", `and ${findings.length - MAX_ROWS} more`] : []),
    ...(notes.length ? ["", ...notes.map((n) => `- ${n}`)] : []),
    "",
    "",
  ].join("\n");
}

export const inActions = () => process.env.GITHUB_ACTIONS === "true";

/** Adds to the page of this Actions run. Not being able to is no reason to fail. */
export function writeStepSummary(text: string): void {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!inActions() || !file) return;
  try {
    appendFileSync(file, text);
  } catch {
    /* the log says the same */
  }
}
