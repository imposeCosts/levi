import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { mapOwasp, normalizeCwe } from "../owasp/mapping.js";
import { baseScore, parseVector } from "../util/cvss.js";
import { relPath } from "../util/paths.js";

export type FindingKind = "code" | "dependency" | "secret" | "config";

const LEVEL_ALIASES: Record<string, Severity> = {
  critical: "critical",
  crit: "critical",
  high: "high",
  error: "high",
  medium: "medium",
  moderate: "medium",
  warning: "medium",
  warn: "medium",
  low: "low",
  note: "low",
  info: "info",
  informational: "info",
  none: "info",
  unknown: "medium",
};

export function normalizeSeverity(raw: unknown): Severity {
  if (typeof raw === "number") return fromScore(raw);
  const s = String(raw ?? "")
    .trim()
    .toLowerCase();
  const n = Number(s);
  if (s && !Number.isNaN(n)) return fromScore(n);
  return LEVEL_ALIASES[s] ?? "medium";
}

/** CVSS-style 0-10 score -> severity. */
export function fromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

/**
 * Stable identity for "the same defect in the same place". Uses the flagged
 * code (whitespace-collapsed) instead of the line number so the fingerprint
 * survives unrelated edits above it. Secrets never hash their snippet.
 */
export function fingerprint(parts: { tool: string; ruleId: string; file?: string; snippet?: string; line?: number; packageName?: string; packageVersion?: string }): string {
  const anchor = parts.snippet ? `s:${parts.snippet.replace(/\s+/g, " ").trim()}` : `l:${parts.line ?? ""}`;
  const key = [parts.tool.toLowerCase(), parts.ruleId, parts.file ?? "", parts.packageName ? `p:${parts.packageName}@${parts.packageVersion ?? ""}` : anchor].join("|");
  return `${parts.tool.toLowerCase()}:${createHash("sha256").update(key).digest("hex").slice(0, 24)}`;
}

function readLines(root: string, file: string, start?: number, end?: number): string | undefined {
  if (!start) return undefined;
  try {
    const lines = readFileSync(path.join(root, file), "utf8").split("\n");
    return lines.slice(start - 1, Math.min(end ?? start, start + 20)).join("\n");
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// SARIF
// ---------------------------------------------------------------------------

/** Where a finding without a file or package is; `null` when it has one of those. */
export function otherPlace(f: Pick<Finding, "file" | "packageName" | "tool">): string | null {
  if (f.file || f.packageName) return null;
  if (f.tool === "gitleaks-history") return "git history";
  if (f.tool.startsWith("trivy-image:")) return `image ${f.tool.slice("trivy-image:".length)}`;
  if (f.tool.startsWith("levi-releases/")) return "package registry";
  if (f.tool.startsWith("image-attestation:")) return `image ${f.tool.slice("image-attestation:".length)}`;
  if (f.tool.startsWith("gitlab/")) return "GitLab settings";
  return /^(gh-secure|github)\//.test(f.tool) ? "GitHub settings" : "?";
}

/** Folders levi keeps downloaded rules in (scanners/rules.ts), as they appear in a rule id. */
const DOWNLOADED = /^.*?(?:^|\.)(?:levi-registry|(?:opengrep|semgrep|trailofbits)-rules\.[0-9a-f]{40})\./;

/**
 * Semgrep/opengrep prefix local rule ids with the rule file's path
 * ("home.me.levi.rules.levi.js.x"). Drop it so ids and fingerprints do not
 * depend on where the rules live.
 */
export function normalizeRuleId(id: string): string {
  if (DOWNLOADED.test(id)) return id.replace(DOWNLOADED, "");
  const i = id.lastIndexOf("rules.levi.");
  return i >= 0 ? id.slice(i + "rules.".length) : id;
}

function titleFor(rule: SarifRule | undefined, ruleId: string, message: string): string {
  const t = rule?.shortDescription?.text ?? rule?.name ?? "";
  if (t && !/^(Semgrep|Opengrep) Finding/i.test(t)) return t;
  const first = message.split(/(?<=[.!?])\s/)[0]?.trim();
  return first && first.length > 8 ? first.slice(0, 140) : ruleId;
}

interface SarifRule {
  id: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  helpUri?: string;
  defaultConfiguration?: { level?: string };
  properties?: Record<string, unknown>;
}

interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  level?: string;
  message?: { text?: string };
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; endLine?: number; snippet?: { text?: string } };
    };
  }>;
  properties?: Record<string, unknown>;
}

interface SarifLog {
  runs?: Array<{
    tool?: { driver?: { name?: string; rules?: SarifRule[] } };
    results?: SarifResult[];
  }>;
}

function tagsOf(rule?: SarifRule): string[] {
  const t = rule?.properties?.tags;
  return Array.isArray(t) ? t.map(String) : [];
}

/** A secret, whoever found it: the community rule packs have rules for those too. */
export const isSecretFinding = (f: Pick<Finding, "tool" | "ruleId">) => f.tool.startsWith("gitleaks") || /(^|\.)generic\.secrets\./.test(f.ruleId);

function kindFor(tool: string, ruleId: string, tags: string[]): FindingKind {
  const lower = tags.map((t) => t.toLowerCase());
  if (isSecretFinding({ tool, ruleId }) || lower.includes("secret")) return "secret";
  if (lower.includes("vulnerability") || tool.startsWith("osv")) return "dependency";
  if (lower.includes("misconfiguration") || lower.includes("iac")) return "config";
  return "code";
}

export function parseSarif(sarif: SarifLog, root: string, toolOverride?: string): Finding[] {
  const out: Finding[] = [];
  for (const runEntry of sarif.runs ?? []) {
    const driver = runEntry.tool?.driver;
    const tool = (toolOverride ?? driver?.name ?? "sarif").toLowerCase().replace(/\s+/g, "-");
    const rules = new Map<string, SarifRule>();
    for (const r of driver?.rules ?? []) rules.set(r.id, r);

    for (const res of runEntry.results ?? []) {
      const rule = (res.ruleId ? rules.get(res.ruleId) : undefined) ?? (res.ruleIndex !== undefined ? driver?.rules?.[res.ruleIndex] : undefined);
      const ruleId = normalizeRuleId(res.ruleId ?? rule?.id ?? "unknown");
      const tags = tagsOf(rule);
      const kind = kindFor(tool, ruleId, tags);
      const loc = res.locations?.[0]?.physicalLocation;
      const file = loc?.artifactLocation?.uri ? relPath(root, decodeURIComponent(loc.artifactLocation.uri)) : undefined;
      const line = loc?.region?.startLine;
      const endLine = loc?.region?.endLine;

      const secScore = rule?.properties?.["security-severity"] ?? res.properties?.["security-severity"];
      const sevTag = tags.find((t) => /^(critical|high|medium|low)$/i.test(t));
      let severity: Severity =
        secScore !== undefined ? normalizeSeverity(Number(secScore)) : sevTag ? normalizeSeverity(sevTag) : normalizeSeverity(res.level ?? rule?.defaultConfiguration?.level ?? "warning");
      if (kind === "secret" && severityRank(severity) < severityRank("high")) severity = "high";

      const cweTags = tags.filter((t) => /cwe/i.test(t));
      const cweProp = rule?.properties?.cwe;
      const cwes = [...cweTags, ...(Array.isArray(cweProp) ? cweProp.map(String) : cweProp ? [String(cweProp)] : [])]
        .map(normalizeCwe)
        .filter((x): x is string => !!x)
        .map((n) => `CWE-${n}`);
      const top10Tags = tags.filter((t) => /owasp|^A\d{2}:/i.test(t));
      const owasp = mapOwasp(cwes, top10Tags, kind);

      // Never hash or keep secret material: secrets anchor on line only.
      const snippet = kind === "secret" ? undefined : (loc?.region?.snippet?.text ?? (file ? readLines(root, file, line, endLine) : undefined));
      const message = kind === "secret" ? `Possible secret (${ruleId})` : (res.message?.text ?? "");

      out.push({
        fingerprint: fingerprint({ tool, ruleId, file, snippet, line }),
        tool,
        ruleId,
        category: cwes[0] ?? ruleId,
        title: titleFor(rule, ruleId, message),
        message: message.slice(0, 2000),
        severity,
        scannerSeverity: severity,
        file,
        line,
        endLine,
        fixedVersions: [],
        cwe: [...new Set(cwes)],
        owaspTop10: owasp.owaspTop10,
        asvs: owasp.asvs,
        helpUri: rule?.helpUri,
        absorbed: [],
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// osv-scanner JSON (richer than its SARIF: package, version, fixed versions)
// ---------------------------------------------------------------------------

interface OsvScannerJson {
  results?: Array<{
    source?: { path?: string };
    packages?: Array<{
      package?: { name?: string; version?: string; ecosystem?: string };
      vulnerabilities?: Array<{
        id: string;
        summary?: string;
        aliases?: string[];
        severity?: Array<{ type?: string; score?: string }>;
        database_specific?: { severity?: string; cwe_ids?: string[] };
        affected?: Array<{
          package?: { name?: string };
          ranges?: Array<{ type?: string; events?: Array<{ fixed?: string }> }>;
        }>;
      }>;
      groups?: Array<{ ids?: string[]; max_severity?: string; experimental_analysis?: Record<string, { called?: boolean }> | null }>;
    }>;
  }>;
}

/** The vector to go by of those an advisory gives: the worst of version 3, else one of version 4 with the scanner's score. */
export function vectorOf(vectors: string[], score: number): Finding["publishedCvss"] {
  const v3 = vectors.flatMap((v) => {
    const m = parseVector(v);
    return m ? [{ vector: v, score: baseScore(m) }] : [];
  });
  if (v3.length) return { vector: v3.reduce((a, b) => (b.score > a.score ? b : a)).vector };
  const v4 = vectors.find((v) => /^CVSS:4\.0(\/[A-Z]{1,3}:[A-Za-z]+)+$/.test(v));
  return v4 && Number.isFinite(score) ? { vector: v4, score } : undefined;
}

export function parseOsvScannerJson(json: OsvScannerJson, root: string): Finding[] {
  const out: Finding[] = [];
  for (const r of json.results ?? []) {
    const file = r.source?.path ? relPath(root, r.source.path) : undefined;
    for (const p of r.packages ?? []) {
      const name = p.package?.name;
      const version = p.package?.version;
      if (!name) continue;
      const groups = p.groups ?? [{ ids: (p.vulnerabilities ?? []).map((v) => v.id) }];
      for (const g of groups) {
        const ids = g.ids ?? [];
        const vulns = (p.vulnerabilities ?? []).filter((v) => ids.includes(v.id));
        const primary = vulns.find((v) => v.id.startsWith("GHSA")) ?? vulns[0];
        if (!primary) continue;
        const fixed = new Set<string>();
        for (const v of vulns)
          for (const a of v.affected ?? [])
            if (!a.package?.name || a.package.name === name)
              // GIT ranges name commit hashes, which no package manager can install.
              for (const rg of a.ranges ?? []) if (rg.type !== "GIT") for (const e of rg.events ?? []) if (e.fixed) fixed.add(e.fixed);
        const cwes = vulns.flatMap((v) => v.database_specific?.cwe_ids ?? []);
        const malicious = ids.some((id) => id.startsWith("MAL-"));
        const severity: Severity = malicious ? "critical" : g.max_severity ? normalizeSeverity(Number(g.max_severity)) : normalizeSeverity(primary.database_specific?.severity ?? "medium");
        const owasp = mapOwasp(cwes, [], "dependency");
        const publishedCvss = vectorOf(
          vulns.flatMap((v) => (v.severity ?? []).flatMap((s) => s.score ?? [])),
          Number(g.max_severity || NaN),
        );
        // osv-scanner follows the calls in Go modules when Go is installed. Nothing here: not analysed.
        const called = Object.values(g.experimental_analysis ?? {}).flatMap((a) => (typeof a?.called === "boolean" ? [a.called] : []));
        out.push({
          fingerprint: fingerprint({ tool: "osv-scanner", ruleId: primary.id, file, packageName: name, packageVersion: version }),
          tool: "osv-scanner",
          ruleId: primary.id,
          category: malicious ? "malicious-package" : "vulnerable-dependency",
          title: `${name}@${version}: ${primary.summary ?? primary.id}`,
          message: `${[...new Set(ids.concat(vulns.flatMap((v) => v.aliases ?? [])))].join(", ")} (${p.package?.ecosystem ?? "?"})`,
          severity,
          scannerSeverity: severity,
          file,
          packageName: name,
          packageVersion: version,
          fixedVersions: [...fixed],
          cwe: [...new Set(cwes)],
          owaspTop10: owasp.owaspTop10,
          asvs: owasp.asvs,
          ...(publishedCvss ? { publishedCvss } : {}),
          ...(called.length ? { usage: { status: called.includes(true) ? ("called" as const) : ("not-called" as const) } } : {}),
          absorbed: [],
        });
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Deterministic dedupe
// ---------------------------------------------------------------------------

/**
 * Collapse findings that are the same defect reported twice: same file and
 * category with lines within 10 of each other, or the same package+version
 * across SCA tools. The most severe finding stays; others are listed in
 * `absorbed`.
 */
/** How far apart two different scanners' reports of the same weakness may be to count as one. */
const CROSS_TOOL_LINES = 3;

/** Checks that the community rules share with zizmor and with levi's own rules, under another category. */
const SAME_CHECK: Array<[communityRule: string, other: string]> = [
  ["github-actions-mutable-action-tag", "zizmor/unpinned-uses"],
  ["dependabot-missing-cooldown", "zizmor/dependabot-cooldown"],
  ["gha-curl-pipe-shell", "ci.curl-pipe-shell"],
  ["bypass-tls-verification", "levi.js.tls-check-off"],
  ["express-res-sendfile", "levi.js.path-traversal"],
  ["secure-set-cookie", "levi.python.login-cookie-flags"],
  ["res-render-injection", "levi.js.template-injection"],
  ["render-template-string", "levi.python.template-injection"],
  ["remote-property-injection", "levi.js.prototype-pollution"],
  ["cors-misconfiguration", "levi.js.cors-origin-copied"],
  ["unverified-jwt-decode", "levi.python.jwt-not-verified"],
  ["jwt-python-none-alg", "levi.python.jwt-weak-check"],
  ["insecure-hash-algorithm-sha1", "levi.python.password-fast-hash"],
  ["md5-used-as-password", "levi.python.password-fast-hash"],
  ["jwt-python-hardcoded-secret", "levi.python.secret-in-code"],
  ["avoid_hardcoded_config_SECRET_KEY", "levi.python.secret-in-code"],
  ["force-ssl-false", "trailofbits.ruby.action-dispatch-insecure-ssl"],
];
const ruleName = (f: Pick<Finding, "ruleId">) => f.ruleId.slice(f.ruleId.lastIndexOf(".") + 1);
const sameCheck = (a: Finding, b: Finding) => SAME_CHECK.some(([rule, other]) => (ruleName(a) === rule && b.ruleId === other) || (ruleName(b) === rule && a.ruleId === other));

/**
 * Rule packs share many rules, under slightly different ids: the registry adds the file's name
 * ("audit.x.x" and "audit.x"). The report of the pack that scanners.rules names first stays, with
 * the highest severity: installing another pack must not give a known finding a new identity, or
 * its suppression would stop working.
 */
function mergePacks(findings: Finding[]): Finding[] {
  const kept: Finding[] = [];
  const byLine = new Map<string, Finding[]>();
  for (const f of findings) {
    if (!f.rulePack || !f.file || f.line === undefined) {
      kept.push(f);
      continue;
    }
    const key = `${f.tool}|${f.file}|${f.line}`;
    const here = byLine.get(key) ?? [];
    const dup = here.find((k) => k.rulePack !== f.rulePack && (ruleName(k) === ruleName(f) || k.category.toLowerCase() === f.category.toLowerCase()));
    if (dup) {
      if (dup.fingerprint !== f.fingerprint) dup.absorbed.push(f.fingerprint);
      if (severityRank(f.severity) > severityRank(dup.severity)) Object.assign(dup, { severity: f.severity, scannerSeverity: f.scannerSeverity });
      continue;
    }
    const copy = { ...f, absorbed: [...f.absorbed] };
    byLine.set(key, [...here, copy]);
    kept.push(copy);
  }
  return kept;
}

/**
 * Collapse duplicate reports, keeping the most severe. Duplicates are: the
 * same fingerprint; the same package vulnerability; the same file and
 * category at the same line from one scanner; or the same file and category
 * within CROSS_TOOL_LINES lines from two different scanners.
 */
export function dedupe(findings: Finding[]): Finding[] {
  const sorted = mergePacks(findings).sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.line ?? 0) - (b.line ?? 0));
  const kept: Finding[] = [];
  for (const f of sorted) {
    const dup = kept.find((k) => {
      // Also when the same code elsewhere in the file went into another report before.
      if (k.fingerprint === f.fingerprint || k.absorbed.includes(f.fingerprint)) return true;
      if (f.packageName && k.packageName) {
        return k.packageName === f.packageName && k.packageVersion === f.packageVersion && sameVuln(k, f);
      }
      if (!f.file || f.file !== k.file) return false;
      if (f.tool !== k.tool && f.line === k.line && isSecretFinding(f) && isSecretFinding(k)) return true;
      if (f.category.toLowerCase() !== k.category.toLowerCase() && !sameCheck(f, k)) return false;
      // One scanner: a duplicate only at the same line (e.g. the same check in two rule
      // packs). Another line is another instance, however close: never hide it.
      if (f.tool === k.tool) return f.line === k.line;
      // Different scanners: the same weakness reported at (nearly) the same place,
      // e.g. one tool points at the source line and the other at the sink.
      if (f.line === undefined || k.line === undefined) return f.line === k.line;
      return Math.abs(f.line - k.line) <= CROSS_TOOL_LINES;
    });
    if (dup) {
      if (dup.fingerprint !== f.fingerprint && !dup.absorbed.includes(f.fingerprint)) dup.absorbed.push(f.fingerprint);
    } else {
      kept.push({ ...f, absorbed: [...f.absorbed] });
    }
  }
  return kept;
}

function sameVuln(a: Finding, b: Finding): boolean {
  const ids = (f: Finding) => new Set([f.ruleId, ...f.message.split(/[,\s()]+/)].filter((x) => /^(GHSA|CVE|PYSEC|GO|RUSTSEC|MAL|OSV)-/.test(x)));
  const A = ids(a);
  for (const x of ids(b)) if (A.has(x)) return true;
  return false;
}
