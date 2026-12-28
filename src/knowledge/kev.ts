import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { Finding } from "../config/schema.js";

/**
 * CISA's public list of vulnerabilities that attackers are known to use. The whole list is
 * downloaded and compared here, so nothing about the project is sent. Cached for a day.
 */
export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DAY = 24 * 3600 * 1000;
const CVE = /\bCVE-\d{4}-\d{4,}\b/g;

export interface KevList {
  cves: Set<string>;
  /** Set when this is an old copy, because the list could not be downloaded: when it was fetched. */
  staleSince?: string;
}

export async function fetchKev(cacheDir: string, fetcher: typeof fetch = fetch, now = Date.now()): Promise<KevList | null> {
  const file = path.join(cacheDir, "cisa-kev.json");
  let old: { at: number; cves: string[] } | null = null;
  try {
    const c = JSON.parse(readFileSync(file, "utf8")) as { at: number; cves: string[] };
    if (typeof c.at === "number" && Array.isArray(c.cves) && c.cves.length) old = c;
  } catch {
    /* no usable cache */
  }
  if (old && now - old.at < DAY && old.at <= now) return { cves: new Set(old.cves) };
  try {
    const r = await fetcher(KEV_URL, { signal: AbortSignal.timeout(20_000), headers: { accept: "application/json" } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const list = ((await r.json()) as { vulnerabilities?: Array<{ cveID?: unknown } | null> })?.vulnerabilities;
    const cves = (Array.isArray(list) ? list : []).map((v) => String(v?.cveID ?? "")).filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id));
    // An empty list is a broken answer, not "nothing is exploited".
    if (!cves.length) throw new Error("no CVE ids in the answer");
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(file, JSON.stringify({ at: now, cves }));
    return { cves: new Set(cves) };
  } catch {
    return old ? { cves: new Set(old.cves), staleSince: new Date(old.at).toISOString().slice(0, 10) } : null;
  }
}

/**
 * CVE ids a dependency finding stands for, aliases included. Only for vulnerabilities in
 * packages: a code finding that mentions a CVE as an example is not that CVE.
 */
export function findingCves(f: Finding): string[] {
  const isPackage = !!f.packageName || f.ruleId === "image.vulnerable-package";
  if (!isPackage && !f.ruleId.startsWith("CVE-")) return [];
  return [...new Set(`${f.ruleId} ${isPackage ? f.message : ""}`.match(CVE) ?? [])];
}

/** Sets `knownExploited`. It stays undefined when the list is not available: unknown is not "no". */
export async function markKnownExploited(findings: Finding[], cacheDir: string, fetcher?: typeof fetch): Promise<{ note?: string }> {
  const withCve = findings.map((f) => ({ f, cves: findingCves(f) })).filter((x) => x.cves.length);
  if (!withCve.length) return {};
  const kev = await fetchKev(cacheDir, fetcher);
  if (!kev) return { note: "CISA's list of known-exploited vulnerabilities could not be read (offline?): severities do not take it into account" };
  for (const { f, cves } of withCve) {
    const hit = cves.some((c) => kev.cves.has(c));
    // An old copy can confirm that something is exploited, not that it is not.
    if (hit || !kev.staleSince) f.knownExploited = hit;
  }
  return kev.staleSince ? { note: `CISA's list of known-exploited vulnerabilities could not be updated: used the copy of ${kev.staleSince}` } : {};
}
