import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { type EcosystemId, type Ledger, type LedgerEntry, SEVERITY_ORDER, type Severity } from "../config/schema.js";
import { compareVersions } from "../deps/candidates.js";
import { inventory, sbomCoverage } from "../deps/inventory.js";
import { directDependencies, pickUpdate, registryVersions } from "../deps/outdated.js";
import { sameName } from "../deps/sbom.js";
import { fetchJson } from "../deps/sources.js";

/** Are things getting better? Time to fix, how fresh the dependencies are, what the SBOM covers. */
const DAY = 86_400_000;

export interface TimeToFix {
  fixed: number;
  /** Fixed in the last 90 days, and found in the same time. */
  recentFixed: number;
  recentFound: number;
  medianDays: number;
  bySeverity: Partial<Record<Severity, { fixed: number; medianDays: number }>>;
  /** Of the fixed findings that had a due date. */
  onTime: number;
  withDue: number;
}

export function median(xs: number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

/** Before `fixedAt` existed, `lastSeen` was set to the time of the fix. */
const fixedAt = (f: LedgerEntry) => Date.parse(f.fixedAt ?? f.lastSeen);

export function timeToFix(ledger: Ledger, now = Date.now()): TimeToFix | null {
  const done = ledger.findings.filter((f) => f.status === "fixed" && Number.isFinite(fixedAt(f) - Date.parse(f.firstSeen)));
  if (!done.length) return null;
  const days = (f: LedgerEntry) => Math.max(0, (fixedAt(f) - Date.parse(f.firstSeen)) / DAY);
  const bySeverity: TimeToFix["bySeverity"] = {};
  for (const s of SEVERITY_ORDER) {
    const of = done.filter((f) => f.severity === s);
    if (of.length) bySeverity[s] = { fixed: of.length, medianDays: median(of.map(days)) };
  }
  const due = done.filter((f) => f.dueAt);
  return {
    fixed: done.length,
    recentFixed: done.filter((f) => now - fixedAt(f) <= 90 * DAY).length,
    recentFound: ledger.findings.filter((f) => now - Date.parse(f.firstSeen) <= 90 * DAY).length,
    medianDays: median(done.map(days)),
    bySeverity,
    // A due date is a day: until its end is in time.
    onTime: due.filter((f) => fixedAt(f) < Date.parse(f.dueAt!) + DAY).length,
    withDue: due.length,
  };
}

export interface Freshness {
  total: number;
  current: number;
  patch: number;
  minor: number;
  major: number;
  /** Direct dependencies whose version or newest release is not known. */
  unknown: string[];
}

/** Direct dependencies against the newest stable release. Sends their names to the registries. */
export async function freshness(root: string): Promise<Freshness> {
  const out: Freshness = { total: 0, current: 0, patch: 0, minor: 0, major: 0, unknown: [] };
  const locked = inventory(root)
    .sources.filter((s) => s.kind === "lockfile")
    .flatMap((s) => s.packages);
  const jobs: Array<{ eco: EcosystemId; type: string; name: string; pin?: string }> = [];
  const pkg = path.join(root, "package.json");
  if (existsSync(pkg)) {
    try {
      const j = JSON.parse(readFileSync(pkg, "utf8")) as Record<string, Record<string, string> | undefined>;
      for (const [name, range] of Object.entries({ ...j.dependencies, ...j.devDependencies }))
        if (!/^(file|link|workspace|git|https?|github):/.test(range)) jobs.push({ eco: "npm", type: "npm", name });
    } catch {
      out.unknown.push("package.json (not readable)");
    }
  }
  const TYPES = { pypi: "pypi", cargo: "cargo", rubygems: "gem", packagist: "composer" } as const;
  const direct = directDependencies(root);
  for (const eco of Object.keys(TYPES) as Array<keyof typeof TYPES>) for (const [name, pin] of direct[eco] ?? []) jobs.push({ eco, type: TYPES[eco], name, pin });

  const one = async (j: (typeof jobs)[number]) => {
    const have = locked.filter((p) => p.type === j.type && sameName(p.type, p.name) === sameName(j.type, j.name)).map((p) => p.version.replace(/^v/, ""));
    // Several versions of one package: the project itself uses the newest, as a rule.
    const current = have.sort(compareVersions).at(-1) ?? j.pin;
    let versions: string[] | null = null;
    if (j.eco === "npm") {
      const r = await fetchJson<{ version?: string }>(`https://registry.npmjs.org/${j.name.startsWith("@") ? `@${encodeURIComponent(j.name.slice(1))}` : encodeURIComponent(j.name)}/latest`).catch(
        () => null,
      );
      versions = r?.data?.version ? [r.data.version] : null;
    } else versions = await registryVersions(j.eco, j.name);
    out.total++;
    if (!current || !versions) {
      out.unknown.push(j.name);
      return;
    }
    const to = pickUpdate(current, versions, true);
    if (!to) out.current++;
    else {
      const [a, b] = [current.split("."), to.split(".")];
      out[a[0] !== b[0] ? "major" : a[1] !== b[1] ? "minor" : "patch"]++;
    }
  };
  for (let i = 0; i < jobs.length; i += 8) await Promise.all(jobs.slice(i, i + 8).map(one));
  return out;
}

const d1 = (n: number) => (n < 10 ? n.toFixed(1) : String(Math.round(n)));
const pct = (a: number, b: number) => (b ? `${Math.floor((a / b) * 100)}%` : "—");

export function timeToFixLines(t: TimeToFix | null): string[] {
  if (!t) return [];
  const sev = Object.entries(t.bySeverity)
    .map(([s, x]) => `${s}: ${d1(x!.medianDays)} (${x!.fixed})`)
    .join(" · ");
  return [
    `- Time to fix (median days, from first scan to the scan that found it gone): **${d1(t.medianDays)}** — ${sev}`,
    ...(t.withDue ? [`- Fixed on time: ${t.onTime} of ${t.withDue} (${pct(t.onTime, t.withDue)})`] : []),
    `- Last 90 days: ${t.recentFound} found, ${t.recentFixed} fixed`,
  ];
}

/** `levi report --progress`. */
export async function progress(root: string, ledger: Ledger) {
  return { timeToFix: timeToFix(ledger), freshness: await freshness(root), sbom: sbomCoverage(root) };
}

export function progressSection(p: Awaited<ReturnType<typeof progress>>): string[] {
  const { freshness: f, sbom: s } = p;
  const known = f.total - f.unknown.length;
  const out = ["## Progress", "", ...(p.timeToFix ? timeToFixLines(p.timeToFix) : ["- Time to fix: nothing fixed yet"])];
  if (!f.total) out.push("- Dependency freshness: no direct dependencies found");
  else
    out.push(
      `- Dependency freshness: **${f.current} of ${known}** direct dependencies (${pct(f.current, known)}) are at the newest release; behind by a patch: ${f.patch}, minor: ${f.minor}, major: ${f.major}${f.unknown.length ? `. Not known: ${f.unknown.slice(0, 5).join(", ")}${f.unknown.length > 5 ? ` and ${f.unknown.length - 5} more` : ""}` : ""}`,
    );
  if (!s) out.push("- SBOM coverage: no SBOM yet (`levi context --sbom`)");
  else if (s.error) out.push(`- SBOM coverage: .levi/sbom.cdx.json cannot be read (${s.error})`);
  else if (!s.total) out.push("- SBOM coverage: no lockfile to compare the SBOM with");
  else
    out.push(
      `- SBOM coverage: **${s.covered} of ${s.total}** locked packages (${pct(s.covered, s.total)}) are in the SBOM${s.created ? ` of ${s.created.slice(0, 10)}` : ""}${s.covered < s.total ? "; trivy leaves development dependencies out, otherwise renew it with `levi context --sbom`" : ""}`,
    );
  return [...out, ""];
}
