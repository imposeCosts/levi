import { mermaidDataFlow } from "../context/pack.js";
import type { PriorReport, ProjectFacts, ThreatModel } from "../config/schema.js";
import { asvsLabel, top10Label } from "../owasp/mapping.js";

const IMPACT = ["existential", "critical", "high", "medium", "low"];
const LIKELIHOOD = ["almost_certain", "likely", "possible", "rare", "very_rare"];
const cell = (s: string | string[]) => (Array.isArray(s) ? s.join(", ") : s).replace(/\|/g, "\\|").replace(/\n/g, " ") || "—";

export const exposureLabel = (e: ProjectFacts["exposure"]) =>
  ({
    internet: "public-facing (internet)",
    internal: "internal only (company network or behind a VPN)",
    "local-cli": "local tool",
    library: "library",
    unknown: "not known yet: public or internal? Threats are rated as if it were public",
  })[e];

/** Human-readable view of threat-model.yaml. Regenerated; edit the YAML. */
/**
 * `prior.detailed` lists each earlier report finding; otherwise only counts are
 * shown, because this file is committed and the findings may be kept private.
 */
export function renderThreatModel(tm: ThreatModel, project?: ProjectFacts, prior?: { reports: PriorReport[]; detailed: boolean }): string {
  const threats = [...tm.threats].sort((a, b) => IMPACT.indexOf(a.impact) - IMPACT.indexOf(b.impact) || LIKELIHOOD.indexOf(a.likelihood) - LIKELIHOOD.indexOf(b.likelihood));
  const out: string[] = [];
  out.push(`# Threat model: ${tm.system}`, "", "> Generated from `.levi/threat-model.yaml` — edit that file, then run `levi init --render`.", "");
  out.push("## 1. System context", "", tm.context, "");
  if (project) {
    out.push(
      `- **Exposure:** ${exposureLabel(project.exposure)}`,
      ...project.exposureEvidence.map((e) => `  - ${cell(e)}`),
      `- **Data handled:** ${project.dataSensitivity.join(", ") || "unspecified"}`,
      `- **Auth model:** ${project.authModel || "unspecified"}`,
      `- **Deploys to:** ${project.deployTarget || "unspecified"}`,
      `- **Stack:** ${[...project.languages, ...project.frameworks].join(", ") || "unknown"}`,
      `- **OWASP ASVS 5.0 target:** Level ${project.asvsLevel}`,
      "",
    );
    if (project.profileBy === "agent") out.push("> The profile above is the agent's reading of the code, not yet confirmed by the owner. Run `levi init --mode interview` to confirm it.", "");
  }
  out.push("## 2. Assets", "", "| asset | description | sensitivity |", "|---|---|---|");
  for (const a of tm.assets) out.push(`| ${cell(a.name)} | ${cell(a.description)} | ${a.sensitivity} |`);
  out.push("", "## 3. Entry points & trust boundaries", "", "| entry point | description | reachable from | trust boundary | reachable assets |", "|---|---|---|---|---|");
  for (const e of tm.entryPoints) out.push(`| ${cell(e.name)} | ${cell(e.description)} | ${e.reach} | ${cell(e.trustBoundary)} | ${cell(e.reachableAssets)} |`);
  const flow = mermaidDataFlow(tm);
  if (flow) out.push("", "```mermaid", flow, "```");
  out.push(
    "",
    "## 4. Threats",
    "",
    "| id | threat | STRIDE | actor | surface | assets | impact | likelihood | status | controls | OWASP | evidence |",
    "|---|---|---|---|---|---|---|---|---|---|---|---|",
  );
  for (const t of threats) {
    const owasp = [...t.owaspTop10, ...t.asvs].join(", ");
    out.push(
      `| ${t.id} | ${cell(t.threat)} | ${cell(t.stride)} | ${t.actor} | ${cell(t.surface)} | ${cell(t.assets)} | ${t.impact} | ${t.likelihood} | ${t.status} | ${cell(t.controls)} | ${cell(owasp)} | ${cell(t.evidence)} |`,
    );
  }
  out.push("", "## 5. Deprioritized", "", "| threat | reason |", "|---|---|");
  for (const d of tm.deprioritized) out.push(`| ${cell(d.threat)} | ${cell(d.reason)} |`);
  out.push("", "## 6. Open questions", "");
  out.push(...(tm.openQuestions.length ? tm.openQuestions.map((q) => `- ${q}`) : ["- none"]));
  out.push("", "## 7. Recommended mitigations", "", "| mitigation | threats | closes class | effort |", "|---|---|---|---|");
  for (const m of tm.mitigations) out.push(`| ${cell(m.mitigation)} | ${cell(m.threatIds)} | ${m.closesClass} | ${m.effort} |`);

  const top = new Set(tm.threats.flatMap((t) => t.owaspTop10));
  const asvs = new Set(tm.threats.flatMap((t) => t.asvs));
  out.push("", "## 8. OWASP coverage", "");
  out.push(`- **Top 10:2025 categories in play:** ${[...top].sort().map(top10Label).join("; ") || "none tagged"}`);
  out.push(
    `- **ASVS 5.0 chapters to verify:** ${
      [...asvs]
        .sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))
        .map(asvsLabel)
        .join("; ") || "none tagged"
    }`,
  );
  const ci = project?.ciSecurity;
  if (ci || prior?.reports.length) {
    out.push("", "## Security testing so far", "");
    if (ci) {
      if (ci.providers.length === 0) out.push("- **CI/CD:** no pipelines found");
      else {
        const t = Object.entries(ci.tooling)
          .map(([k, v]) => `${k}: ${v.join(", ")}`)
          .join("; ");
        out.push(`- **CI/CD (${ci.providers.join(", ")}):** ${t || "no security tooling"}`);
        if (ci.gaps.length) out.push(`- **CI/CD gaps:** ${ci.gaps.join(", ")}`);
        if (ci.findings) out.push(`- **Risky pipeline patterns:** ${ci.findings} (run \`levi scan\`; they are tracked as findings)`);
      }
    }
    if (prior?.reports.length) {
      out.push("", "| source | kind | from | date | findings | not marked fixed | facts |", "|---|---|---|---|---|---|---|");
      for (const r of prior.reports) {
        const open = r.findings.filter((f) => f.status === "open" || f.status === "unknown").length;
        out.push(`| ${r.id} | ${r.kind} | ${cell(r.vendor)} | ${cell(r.date)} | ${r.findings.length} | ${open} | ${r.facts.length} |`);
      }
      if (prior.detailed) {
        out.push("", "| finding | severity | status | location | title |", "|---|---|---|---|---|");
        for (const r of prior.reports) for (const f of r.findings) out.push(`| ${r.id}/${cell(f.id)} | ${f.severity} | ${f.status} | ${cell(f.location)} | ${cell(f.title)} |`);
        const facts = prior.reports.flatMap((r) => r.facts.map((f) => `- ${cell(f.text)} (${r.id}, ${f.topic})`));
        if (facts.length) out.push("", "What added documents say (not checked against the code):", "", ...facts);
      } else {
        out.push("", "_Details are kept in `.levi/private/prior-reports.yaml` (not committed)._");
      }
    }
  }
  out.push("", "## 9. Provenance", "");
  const p = tm.provenance;
  out.push(`- mode: ${p.mode}`, `- date: ${p.date}`, `- commit: ${p.commit ?? "n/a"}`, `- backend: ${p.backend ?? "n/a"}`, `- owner: ${p.owner ?? "unset"}`, "");
  return out.join("\n");
}
