import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { Ledger, ProjectFacts, ThreatModel } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { asvsLabel } from "../owasp/mapping.js";
import { openFindings } from "../triage/ledger.js";
import { run, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { canAsk } from "../util/ask.js";

/**
 * The project's security context, for people and for coding agents. Rendered from
 * .levi/project.yaml, threat-model.yaml and the ledger: no agent call. Text in those files was
 * partly drafted by an agent from the repository, so everything written into AGENTS.md /
 * CLAUDE.md (which other agents read as instructions) is built from structured fields, flattened
 * to plain text and capped.
 */

/** Plain, single-line text: no markup, HTML, code spans, links or headings. */
export function plain(s: string | undefined, max = 160): string {
  const t = (s ?? "")
    .replace(/<!--|-->/g, " ")
    .replace(/[<>`[\]{}|*_#\\]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/** One rule per ASVS 5.0 chapter, in levi's own words. */
const CHAPTER_RULES: Record<string, string> = {
  V1: "Encode output for its context and use parameterised queries and the framework's escaping; never build SQL, shell, HTML or URLs from strings.",
  V2: "Validate input at the trust boundary against an allowlist schema, and enforce business limits on the server.",
  V3: "Keep the framework's XSS protection, CSP and cookie flags (Secure, HttpOnly, SameSite) on; never put user data into innerHTML or its equivalents.",
  V4: "Every API route checks authentication and authorization and returns only the fields the caller needs.",
  V5: "Resolve and confine file paths, check upload type and size, and never serve uploads from an executable location.",
  V6: "Use the existing authentication code; never write new password, MFA or reset logic.",
  V7: "Renew the session at login, expire sessions, and keep session tokens in secure cookies only.",
  V8: "Check on the server that the caller may access each object it names (no IDOR); deny by default.",
  V9: "Verify token signature, algorithm, issuer, audience and expiry; never accept unsigned tokens.",
  V10: "Use PKCE, exact redirect URI matching and the state parameter in OAuth and OIDC flows.",
  V11: "Use the platform's vetted cryptography and a CSPRNG; no custom crypto, MD5 or SHA-1 for security.",
  V12: "Use TLS for every outbound call and never turn certificate verification off.",
  V13: "Secrets come from the environment or a secret manager, never from the repository; no debug modes in production.",
  V14: "Do not log or return secrets or personal data beyond what is needed.",
  V15: "Add or update dependencies only through review (levi deps gates them); keep them pinned.",
  V16: "Log security events such as failed logins and denied access, without secrets or personal data, and fail closed on errors.",
};

const OPEN_STATUS = new Set(["unmitigated", "partially_mitigated"]);
const RANK = { existential: 0, critical: 1, high: 2, medium: 3, low: 4 } as const;

function topThreats(tm: ThreatModel | null, n: number) {
  return [...(tm?.threats ?? [])]
    .filter((t) => OPEN_STATUS.has(t.status))
    .sort((a, b) => RANK[a.impact] - RANK[b.impact])
    .slice(0, n);
}

function rulesFor(tm: ThreatModel | null): string[] {
  const chapters = [...new Set((tm?.threats ?? []).flatMap((t) => t.asvs))].filter((c) => CHAPTER_RULES[c]).sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)));
  const base = chapters.length ? chapters : ["V1", "V8", "V13", "V15"];
  return base.map((c) => `${CHAPTER_RULES[c]} (ASVS ${c})`);
}

/** Mermaid flowchart: entry points grouped by trust boundary, arrows to the assets they reach. */
export function mermaidDataFlow(tm: ThreatModel | null): string | null {
  if (!tm || tm.entryPoints.length === 0) return null;
  const q = (s: string) => `"${plain(s, 60).replace(/"/g, "#quot;")}"`;
  const eps = tm.entryPoints.slice(0, 20);
  const assets = tm.assets.slice(0, 20);
  const assetId = new Map(assets.map((a, i) => [a.name.toLowerCase(), `A${i}`]));
  const lines = ["flowchart LR"];
  const boundaries = [...new Set(eps.map((e) => e.trustBoundary || "unspecified"))];
  boundaries.forEach((b, bi) => {
    lines.push(`  subgraph B${bi}[${q(b)}]`);
    eps.forEach((e, i) => {
      if ((e.trustBoundary || "unspecified") === b) lines.push(`    E${i}[${q(e.name)}]`);
    });
    lines.push("  end");
  });
  assets.forEach((a, i) => lines.push(`  A${i}[(${q(a.name)})]`));
  eps.forEach((e, i) => {
    for (const r of e.reachableAssets) {
      const id = assetId.get(r.toLowerCase());
      if (id) lines.push(`  E${i} --> ${id}`);
    }
  });
  return lines.join("\n");
}

export function renderSecurityContext(project: ProjectFacts, tm: ThreatModel | null, ledger: Ledger | null): string {
  const open = ledger ? openFindings(ledger) : [];
  const bySev = (s: string) => open.filter((f) => f.severity === s).length;
  const out = [
    `# Security context: ${plain(project.name, 80)}`,
    "",
    "> Maintained by levi (`levi context`). Built from `.levi/project.yaml`, `.levi/threat-model.yaml` and the findings ledger; edit those, not this file.",
    "",
    "## The system",
    "",
    plain(tm?.context ?? project.description, 1200) || "Not described yet: run `levi init`.",
    "",
    `- **Exposure:** ${project.exposure}`,
    `- **Data handled:** ${project.dataSensitivity.join(", ") || "unspecified"}`,
    `- **Authentication:** ${plain(project.authModel, 120) || "unspecified"}`,
    `- **Runs on:** ${plain(project.deployTarget, 120) || "unspecified"}`,
    `- **Stack:** ${[...project.languages, ...project.frameworks].join(", ") || "unknown"}`,
    `- **OWASP ASVS 5.0 target:** Level ${project.asvsLevel}`,
    ...(project.profileBy === "agent" ? ["", "_The profile was read from the code by an agent and is not yet confirmed by the owner._"] : []),
    "",
  ];
  if (tm?.entryPoints.length) {
    out.push("## Entry points and trust boundaries", "");
    for (const e of tm.entryPoints.slice(0, 25)) out.push(`- **${plain(e.name, 60)}** (${plain(e.trustBoundary, 80)}): ${plain(e.description, 160)}`);
    out.push("");
    const flow = mermaidDataFlow(tm);
    if (flow) out.push("```mermaid", flow, "```", "");
  }
  const threats = topThreats(tm, 10);
  if (threats.length) {
    out.push("## Open threats", "", "| id | threat | impact | status |", "|---|---|---|---|");
    for (const t of threats) out.push(`| ${t.id} | ${plain(t.threat, 120)} | ${t.impact} | ${t.status.replace("_", " ")} |`);
    out.push("");
  }
  out.push("## Rules for changing this code", "");
  for (const m of (tm?.mitigations ?? []).slice(0, 8)) out.push(`- ${plain(m.mitigation, 200)} (${m.threatIds.join(", ")})`);
  for (const r of rulesFor(tm)) out.push(`- ${r}`);
  out.push(
    "",
    "## Checking a change",
    "",
    "```bash",
    "levi scan               # scanners + agent verification of new findings",
    "levi deps check <purl>  # before adding or updating a dependency",
    "levi secure             # the whole check and a fix plan",
    "```",
    "",
    `${ledger ? `Open findings now: ${open.length} (${["critical", "high", "medium", "low"].map((s) => `${bySev(s)} ${s}`).join(", ")}). ` : ""}Chapters to verify: ${[...new Set((tm?.threats ?? []).flatMap((t) => t.asvs))].map(asvsLabel).join("; ") || "none tagged"}.`,
    "",
  );
  return out.join("\n");
}

export const BLOCK_START = "<!-- levi:security-context:start -->";
export const BLOCK_END = "<!-- levi:security-context:end -->";

/** The short section for AGENTS.md / CLAUDE.md: facts and rules, plain text only. */
export function agentsBlock(project: ProjectFacts, tm: ThreatModel | null): string {
  const lines = [
    BLOCK_START,
    "## Security context (kept up to date by levi; edit .levi/, not this block)",
    "",
    `- Exposure: ${project.exposure}. Data: ${project.dataSensitivity.join(", ") || "unspecified"}. Auth: ${plain(project.authModel, 100) || "unspecified"}. ASVS target: L${project.asvsLevel}.`,
  ];
  const boundaries = [...new Set((tm?.entryPoints ?? []).map((e) => plain(e.trustBoundary, 80)).filter(Boolean))].slice(0, 6);
  if (boundaries.length) lines.push(`- Trust boundaries: ${boundaries.join("; ")}.`);
  const threats = topThreats(tm, 5);
  if (threats.length) lines.push(`- Open threats: ${threats.map((t) => `${t.id} ${plain(t.threat, 80)}`).join("; ")}.`);
  lines.push("", "When you change code here:");
  for (const r of rulesFor(tm).slice(0, 8)) lines.push(`- ${r}`);
  lines.push(
    "- Run `levi scan` before you finish, and `levi deps check <purl>` (e.g. pkg:npm/name@1.2.3) before adding a dependency.",
    "",
    "Full context: .levi/SECURITY_CONTEXT.md. Threat model: .levi/threat-model.md.",
    BLOCK_END,
  );
  return lines.join("\n");
}

/** Insert the block, or replace the one already there. */
export function upsertBlock(existing: string | null, block: string): string {
  if (!existing) return `${block}\n`;
  const s = existing.indexOf(BLOCK_START);
  const e = existing.indexOf(BLOCK_END);
  if (s >= 0 && e > s) return existing.slice(0, s) + block + existing.slice(e + BLOCK_END.length);
  return `${existing.replace(/\n*$/, "\n\n")}${block}\n`;
}

const SECURITY_MD = (name: string) => `# Security policy

## Reporting a vulnerability

Please report security issues in ${plain(name, 80)} privately, not in public issues:

- Use GitHub's "Report a vulnerability" (private vulnerability reporting) on this repository, or
- email: SECURITY-CONTACT@EXAMPLE.COM  <!-- replace before publishing -->

Include what you found, how to reproduce it, and the impact you expect. We will acknowledge your report within 3 working days and keep you informed until it is fixed. Please give us 90 days before disclosing publicly.

## Supported versions

Only the latest release receives security fixes.  <!-- adjust if you support more -->
`;

export interface ContextOptions {
  /** Write the block into AGENTS.md / CLAUDE.md: true, false, or "ask" at a terminal. */
  agentsMd?: boolean | "ask";
  securityMd?: boolean;
  sbom?: boolean;
}

/** Write SECURITY_CONTEXT.md and, if asked, the agent block, SECURITY.md and an SBOM. Returns what was written. */
export async function writeContextPack(root: string, o: ContextOptions = {}): Promise<string[]> {
  const state = new ProjectState(root);
  const project = state.project();
  const tm = state.threatModel();
  let ledger: Ledger | null = null;
  try {
    ledger = state.ledger();
  } catch {
    /* no scan yet */
  }
  const written: string[] = [state.writeText("SECURITY_CONTEXT.md", renderSecurityContext(project, tm, state.shared ? ledger : null))];

  let agents = o.agentsMd ?? false;
  if (agents === "ask") {
    if (!canAsk()) agents = false;
    else {
      const { confirm } = await import("@inquirer/prompts");
      const targets = ["AGENTS.md", "CLAUDE.md"].filter((f) => existsSync(path.join(root, f)));
      agents = await confirm({
        message: `Add a security section to ${targets.length ? targets.join(" and ") : "a new AGENTS.md"} so coding agents follow this project's security rules?`,
        default: true,
      });
    }
  }
  if (agents) {
    const block = agentsBlock(project, tm);
    const targets = ["AGENTS.md", "CLAUDE.md"].filter((f) => existsSync(path.join(root, f)));
    for (const f of targets.length ? targets : ["AGENTS.md"]) {
      const file = path.join(root, f);
      writeFileSync(file, upsertBlock(existsSync(file) ? readFileSync(file, "utf8") : null, block));
      written.push(file);
    }
  }
  if (o.securityMd) {
    const file = path.join(root, "SECURITY.md");
    if (existsSync(file) || existsSync(path.join(root, ".github", "SECURITY.md"))) log.info("SECURITY.md exists: left as is");
    else {
      writeFileSync(file, SECURITY_MD(project.name));
      written.push(file);
    }
  }
  if (o.sbom) {
    if (!(await which("trivy"))) log.warn("SBOM skipped: trivy is not installed (levi setup trivy)");
    else {
      const out = state.p("sbom.cdx.json");
      const r = await run("trivy", ["fs", "--quiet", "--format", "cyclonedx", "--output", out, "."], { cwd: root, timeoutMs: 15 * 60_000 });
      if (r.exitCode === 0 && existsSync(out)) written.push(out);
      else log.warn(`SBOM failed (trivy exit ${r.exitCode}): ${r.stderr.slice(-200)}`);
    }
  }
  return written;
}
