import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { type BackendName, type Finding, type LedgerEntry, type PriorFinding, type PriorReport, type Severity, severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { runStamp } from "../git/worktree.js";
import { mapOwasp } from "../owasp/mapping.js";
import { ledgerReport } from "../report/markdown.js";
import { oneLine } from "../report/plain.js";
import { fingerprint } from "../scanners/normalize.js";
import { IMPORT_TOOL, reported, sha } from "../triage/hunt.js";
import { mergeScan, openFindings } from "../triage/ledger.js";
import { cvssText } from "../triage/cvss.js";
import { verifyFindings } from "../triage/verify.js";
import { redact } from "../util/events.js";
import { isIgnored } from "../util/gitignore.js";
import { log, plain } from "../util/log.js";
import { confine } from "../util/paths.js";
import { documentReader, expandSource, parseSource, readSources } from "./context-add.js";

/**
 * `levi triage`: another tool's or tester's findings, checked like levi's own. What names a place in
 * this code goes into the ledger and to the verifier. The rest is listed for a person: an agent that
 * has to guess the place would check something else.
 */

/** A file of this project that agents may see. */
function ours(root: string, file: string): string | null {
  try {
    const abs = confine(root, file);
    if (!existsSync(abs) || !statSync(abs).isFile()) return null;
    const rel = path.relative(confine(root, "."), abs).split(path.sep).join("/");
    return isIgnored(root, rel) || rel.split("/").includes("node_modules") ? null : rel;
  } catch {
    return null;
  }
}

/** "src/a.js:12", "src/a.js line 12", "file:///build/src/a.js#L12" as a place in this project; null when it is none. */
export function placeIn(root: string, location: string): { file: string; line?: number } | null {
  for (const token of location.split(/[\s`"'(),;]+/)) {
    if (!token || /^https?:\/\//i.test(token)) continue;
    const m = /^(.*?)(?::(\d+)(?:[:-]\d+)*|#L(\d+)(?:-L?\d+)?)?[:.]?$/.exec(token)!;
    let p = m[1]!.replace(/^file:\/\//i, "").replaceAll("\\", "/");
    try {
      p = decodeURIComponent(p);
    } catch {
      /* a "%" that is part of the name */
    }
    if (!/[^/]\.\w+$/.test(p)) continue;
    const abs = path.resolve(root);
    if (p.startsWith(`${abs}/`)) p = p.slice(abs.length + 1);
    // As the other tool saw it: another checkout or a container puts directories in front. Never the bare name.
    const parts = p.replace(/^(\.?\/)+/, "").split("/");
    const tries = parts.map((_, i) => parts.slice(i)).filter((t, i) => i === 0 || t.length > 1);
    const file = tries.map((t) => ours(root, t.join("/"))).find((f) => f);
    if (!file) continue;
    const line = Number(m[2] ?? m[3] ?? /\blines?\s*:?\s*(\d+)/i.exec(location)?.[1] ?? 0);
    const lines = readFileSync(path.join(root, file), "utf8").split("\n").length;
    // A line past the end is from another version: the file still is the place.
    return { file, ...(line >= 1 && line <= lines ? { line } : {}) };
  }
  return null;
}

function toFinding(root: string, r: PriorReport, p: PriorFinding, at: { file: string; line?: number }): Finding {
  const text = (s: string, max: number) => redact(plain(s, max)).trim();
  const code = readFileSync(path.join(root, at.file), "utf8");
  const secret = p.cwe.some((c) => /^CWE-(798|259|321|312|522)$/.test(c));
  const category = p.cwe[0] ?? "other";
  const ruleId = `import.${category.toLowerCase()}`;
  const from = oneLine(r.title || r.vendor || path.basename(r.source), 60);
  const owasp = mapOwasp(p.cwe, p.owaspTop10, secret ? "secret" : "code");
  return {
    // Without a kind of its own the title tells two findings on one line apart. A secret never goes in.
    fingerprint: fingerprint({
      tool: IMPORT_TOOL,
      ruleId: p.cwe.length ? ruleId : `${ruleId}|${p.title}`,
      file: at.file,
      line: at.line,
      snippet: secret || !at.line ? undefined : code.split("\n")[at.line - 1],
    }),
    tool: IMPORT_TOOL,
    ruleId,
    category: p.cwe.length ? category : ruleId,
    title: text(p.title, 160),
    message: [text(p.summary, 1200), p.recommendation ? `Advice in the report: ${text(p.recommendation, 400)}` : "", `From: ${from}, ${oneLine(p.id, 40)}.`].filter(Boolean).join(" "),
    severity: p.severity,
    scannerSeverity: p.severity,
    ...at,
    fixedVersions: [],
    cwe: p.cwe,
    owaspTop10: owasp.owaspTop10,
    asvs: owasp.asvs,
    absorbed: [],
    checked: { file: sha(code) },
  };
}

export async function triage(root: string, args: string[], o: { backend?: BackendName; minSeverity: Severity; verify?: boolean }): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first");
  const queue = args.map(parseSource).flatMap(expandSource);
  const reader = await documentReader(state, queue, o.backend);
  if (!reader) return 1;
  const reports = await readSources(queue, { version: 1, reports: [] }, reader.agent);
  const all = reports.flatMap((r) => r.findings.map((p) => ({ r, p })));
  if (!all.length) {
    log.warn("no findings could be read");
    return 1;
  }

  const ledger = state.ledger();
  const settled = all.filter(({ p }) => p.status === "fixed" || p.status === "accepted");
  const unplaced: typeof all = [];
  const known: LedgerEntry[] = [];
  const fresh: Finding[] = [];
  for (const x of all) {
    if (settled.includes(x)) continue;
    const at = placeIn(root, x.p.location);
    if (!at) {
      unplaced.push(x);
      continue;
    }
    const f = toFinding(root, x.r, x.p, at);
    const before = ledger.findings.find((e) => e.status !== "fixed" && reported(f, [e]));
    if (before) known.push(before);
    else if (!reported(f, fresh)) fresh.push(f);
  }
  const list = (title: string, lines: string[]) => {
    if (!lines.length) return;
    log.info(`${title}:`);
    for (const l of lines.slice(0, 20)) log.info(`  ${l}`);
    if (lines.length > 20) log.info(`  and ${lines.length - 20} more`);
  };
  const named = ({ p }: { p: PriorFinding }) => `${p.severity.padEnd(8)} ${oneLine(p.title, 100)}${p.location ? `  @ ${oneLine(p.location, 100)}` : ""}`;
  if (settled.length) log.info(`${settled.length} finding(s) left out: the report says they are fixed or accepted`);
  list(
    "known already",
    known.map((e) => `${e.status.padEnd(14)} ${e.file}:${e.line ?? "?"}  ${oneLine(e.title, 100)}`),
  );
  list("no place in this code, so not checked. Look at these yourself", unplaced.map(named));

  if (fresh.length) {
    const sum = await mergeScan(ledger, fresh, { cfg: state.config(), project: state.project(), suppressions: state.suppressions(), root, completeTools: [], threatModel: state.threatModel() });
    state.saveLedger(ledger);
    log.ok(`ledger: ${sum.new} new, ${sum.reopened} reopened, ${sum.suppressed} suppressed`);
    // Levels that do not count for the exit code are checked too: that is what the command is for.
    if (o.verify !== false) await verifyFindings(root, state, { backend: o.backend, minSeverity: "info", only: new Set(fresh.map((f) => f.fingerprint)) });
  }

  const final = state.ledger();
  const mine = new Set(fresh.map((f) => f.fingerprint));
  const entries = final.findings.filter((f) => mine.has(f.fingerprint));
  const cell = (s: string) => oneLine(s, 200).replaceAll("|", "\\|");
  const section = [
    "## Findings from your reports",
    "",
    "| result | severity | CVSS | finding | place | why |",
    "|---|---|---|---|---|---|",
    ...entries.map(
      (f) =>
        `| ${f.verification?.verdict.replaceAll("_", " ") ?? "not checked"} | ${f.severity} | ${cvssText(f.cvss) ?? "—"} | ${cell(f.title)} | \`${cell(`${f.file}:${f.line ?? "?"}`)}\` | ${cell(f.verification?.rationale ?? "—")} |`,
    ),
    ...known.map((f) => `| known already (${f.status}) | ${f.severity} | ${cvssText(f.cvss) ?? "—"} | ${cell(f.title)} | \`${cell(`${f.file}:${f.line ?? "?"}`)}\` | — |`),
    ...unplaced.map(({ p }) => `| no place in this code | ${p.severity} | — | ${cell(p.title)} | ${cell(p.location) || "—"} | look at it yourself |`),
    "",
  ];
  log.ok(`report: ${state.writeReport(`triage-${runStamp()}.md`, ledgerReport(final, `levi triage — ${state.project().name}`, section))}`);
  const count = (v: string) => entries.filter((f) => f.verification?.verdict === v).length;
  const unchecked = entries.filter((f) => !f.verification && f.status !== "accepted").length;
  log.info(
    `${count("true_positive")} confirmed, ${count("false_positive")} false, ${count("needs_manual_review")} need a look${unchecked ? `, ${unchecked} not checked` : ""}, ${known.length} known already, ${unplaced.length} without a place`,
  );
  return openFindings(final).some((f) => mine.has(f.fingerprint) && severityRank(f.severity) >= severityRank(o.minSeverity)) ? 2 : 0;
}
