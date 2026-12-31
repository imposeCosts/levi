import type { Ledger, LedgerEntry } from "../config/schema.js";
import { percent } from "../decisions/client.js";
import type { FileRisk } from "../decisions/scan.js";
import { SEVERITY_ORDER } from "../config/schema.js";
import { asvsLabel, top10Label } from "../owasp/mapping.js";
import { otherPlace } from "../scanners/normalize.js";
import { openFindings } from "../triage/ledger.js";
import { browserText } from "../triage/browser.js";
import { reachText, workOrder } from "../triage/reachability.js";
import { usageText } from "../deps/usage.js";
import { timeToFix, timeToFixLines } from "./progress.js";

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function findingRow(f: LedgerEntry): string {
  const where = f.packageName ? `${f.packageName}@${f.packageVersion}` : f.file ? `${f.file}:${f.line ?? "?"}` : (otherPlace(f) ?? "?");
  const overdue = f.dueAt && new Date(f.dueAt) < new Date() ? " ⚠ overdue" : "";
  const usage = browserText(f) ?? reachText(f) ?? usageText(f.usage);
  return `| ${f.severity}${f.knownExploited ? " (exploited)" : ""} | ${esc(f.title).slice(0, 90)}${usage ? ` _(${esc(usage)})_` : ""}${f.estimate ? ` _(estimate: ${percent(f.estimate.p)} real)_` : ""} | \`${esc(where)}\` | ${f.owaspTop10.join(", ") || "—"} | ${f.status} | ${f.dueAt ?? "—"}${overdue} | ${esc(f.ownerHint ?? "—").slice(0, 40)} | \`${f.fingerprint}\` |`;
}

export const UNCALIBRATED =
  "Estimates are uncalibrated scores of a small local model, not checked against real outcomes. In a test on 60 CVEs the suggested model (d1-2B) could not tell vulnerable code from fixed code. They close and rate nothing.";

/** The files the decision model rates highest, for the scan report. */
export function riskSection(risk: FileRisk[]): string[] {
  if (!risk.length) return [];
  const top = [...risk].sort((a, b) => b.p - a.p || a.file.localeCompare(b.file)).slice(0, 10);
  return [
    "## Files by estimated risk",
    "",
    `${UNCALIBRATED} Model: ${risk[0]!.model}; ${risk.length} file(s) estimated.`,
    "",
    "| file | estimate |",
    "|---|---|",
    ...top.map((r) => `| \`${esc(r.file.replaceAll("`", "'"))}\` | ${percent(r.p)} |`),
    "",
  ];
}

export function ledgerReport(ledger: Ledger, title: string, extra: string[] = []): string {
  const open = openFindings(ledger).sort(workOrder);
  const out: string[] = [`# ${title}`, "", `_Generated ${new Date().toISOString()}_`, "", ...extra];

  const bySev = SEVERITY_ORDER.map((s) => `${s}: ${open.filter((f) => f.severity === s).length}`).join(" · ");
  const overdue = open.filter((f) => f.dueAt && new Date(f.dueAt) < new Date()).length;
  out.push("## Summary", "", `- Open findings: **${open.length}** (${bySev})`, `- Past SLA: **${overdue}**`);
  const exploited = open.filter((f) => f.knownExploited).length;
  if (exploited) out.push(`- Known to be exploited (CISA): **${exploited}**`);
  const notCalled = open.filter((f) => f.usage?.status === "not-called").length;
  if (notCalled) out.push(`- Vulnerable Go code that nothing calls today: **${notCalled}** (look at the others first)`);
  const reached = open.filter((f) => f.reachability?.verdict === "reachable").length;
  if (reached) out.push(`- Vulnerable packages whose weak spot your code reaches, as an agent traced it: **${reached}** (listed first)`);
  const counts = (st: string) => ledger.findings.filter((f) => f.status === st).length;
  out.push(
    `- Fixed: ${counts("fixed")} · Accepted risk: ${counts("accepted")} · False positive: ${counts("false_positive")}`,
    ...(extra.includes("## Progress") ? [] : timeToFixLines(timeToFix(ledger))),
    "",
  );

  const top = new Map<string, number>();
  const asvs = new Map<string, number>();
  for (const f of open) {
    f.owaspTop10.forEach((t) => top.set(t, (top.get(t) ?? 0) + 1));
    f.asvs.forEach((v) => asvs.set(v, (asvs.get(v) ?? 0) + 1));
  }
  if (top.size) {
    out.push("## OWASP Top 10:2025", "", "| category | open findings |", "|---|---|");
    for (const [k, v] of [...top.entries()].sort(([a], [b]) => a.localeCompare(b))) out.push(`| ${top10Label(k)} | ${v} |`);
    out.push("");
  }
  if (asvs.size) {
    out.push("## OWASP ASVS 5.0 chapters affected", "", "| chapter | open findings |", "|---|---|");
    for (const [k, v] of [...asvs.entries()].sort((a, b) => Number(a[0].slice(1)) - Number(b[0].slice(1)))) out.push(`| ${asvsLabel(k)} | ${v} |`);
    out.push("");
  }
  out.push("## Open findings", "", "| severity | title | location | OWASP | status | due | owner | fingerprint |", "|---|---|---|---|---|---|---|---|");
  for (const f of open) out.push(findingRow(f));
  if (open.some((f) => f.estimate)) out.push("", UNCALIBRATED);
  out.push("");
  return out.join("\n");
}
