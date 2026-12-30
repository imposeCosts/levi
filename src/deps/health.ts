import type { DepPolicy } from "../config/schema.js";
import type { PackageRef } from "./ecosystems.js";
import { hasLicenseRules, licenseAllowed } from "./licenses.js";
import { type DepsDevResult, fetchJson, type Health, type RegistryResult } from "./sources.js";

/** Is the package looked after, by how many people, and under which licence? */
export type HealthResult = ({ ok: true } & Health) | { ok: false; error: string };

const newest = (times: Array<string | undefined>) =>
  times
    .filter((t): t is string => !!t && Number.isFinite(Date.parse(t)))
    .sort((a, b) => Date.parse(a) - Date.parse(b))
    .at(-1);
/** Old PyPI records hold a whole licence text where an id belongs. */
const short = (s?: string | null) => (s && s.length <= 100 && !s.includes("\n") ? s : undefined);

async function fromRegistry(p: PackageRef): Promise<Health> {
  const name = encodeURIComponent(p.name);
  const need = async <T>(url: string): Promise<T> => {
    const r = await fetchJson<T>(url);
    if (r.status !== 200 || !r.data) throw new Error(`HTTP ${r.status}`);
    return r.data;
  };
  switch (p.ecosystem) {
    case "pypi": {
      const d = await need<{
        info?: { version?: string; license_expression?: string | null };
        urls?: Array<{ upload_time_iso_8601?: string }>;
        ownership?: { organization?: string | null; roles?: unknown[] };
      }>(`https://pypi.org/pypi/${name}/json`);
      const roles = d.ownership?.roles?.length;
      return { latest: d.info?.version, latestAt: newest((d.urls ?? []).map((u) => u.upload_time_iso_8601)), maintainers: d.ownership?.organization ? undefined : roles || undefined };
    }
    case "cargo": {
      const [d, owners] = await Promise.all([
        need<{ crate?: { max_stable_version?: string | null; max_version?: string }; versions?: Array<{ num?: string; created_at?: string; license?: string }> }>(
          `https://crates.io/api/v1/crates/${name}`,
        ),
        need<{ users?: Array<{ kind?: string }> }>(`https://crates.io/api/v1/crates/${name}/owners`).catch(() => null),
      ]);
      const team = owners?.users?.some((u) => u.kind === "team");
      return {
        latest: d.crate?.max_stable_version ?? d.crate?.max_version,
        latestAt: newest((d.versions ?? []).map((v) => v.created_at)),
        maintainers: team ? undefined : owners?.users?.length,
        license: d.versions?.find((v) => v.num === p.version)?.license?.replace(/\//g, " OR "),
      };
    }
    case "rubygems": {
      const [versions, owners] = await Promise.all([
        need<Array<{ number?: string; created_at?: string; prerelease?: boolean; licenses?: string[] | null }>>(`https://rubygems.org/api/v1/versions/${name}.json`),
        need<unknown[]>(`https://rubygems.org/api/v1/gems/${name}/owners.json`).catch(() => null),
      ]);
      // A gem lists the licences one can choose from.
      return {
        latest: versions.find((v) => !v.prerelease)?.number,
        latestAt: newest(versions.map((v) => v.created_at)),
        maintainers: owners?.length,
        license: versions.find((v) => v.number === p.version)?.licenses?.join(" OR ") || undefined,
      };
    }
    case "packagist": {
      if (!/^[\w.-]+\/[\w.-]+$/.test(p.name)) throw new Error("unexpected package name");
      const d = await need<{ package?: { maintainers?: unknown[]; versions?: Record<string, { version?: string; time?: string; license?: string[] }> } }>(
        `https://packagist.org/packages/${p.name}.json`,
      );
      const all = Object.values(d.package?.versions ?? {}).filter((v) => /^v?\d/.test(v.version ?? "") && !/dev/.test(v.version!));
      const last = newest(all.map((v) => v.time));
      return {
        latest: all.find((v) => v.time === last)?.version?.replace(/^v/, ""),
        latestAt: last,
        maintainers: d.package?.maintainers?.length,
        license: all.find((v) => v.version?.replace(/^v/, "") === p.version)?.license?.join(" OR ") || undefined,
      };
    }
    default:
      throw new Error(`no upkeep data for ${p.ecosystem}`);
  }
}

export async function healthLookup(p: PackageRef, registry: RegistryResult, depsDev: DepsDevResult): Promise<HealthResult> {
  const found = depsDev.ok ? short(depsDev.licenses?.join(" AND ")) : undefined;
  let h: Health = {};
  let error = "";
  try {
    // A package that is not on the registry has no upkeep to ask about.
    h = registry.ok ? (registry.health ?? (await fromRegistry(p))) : {};
    if (!registry.ok) error = registry.error;
  } catch (e) {
    error = (e as Error).message;
  }
  // The registry's own field first; deps.dev when it is missing or free text ("SEE LICENSE IN ...").
  const own = short(h.license);
  const license = own && licenseAllowed(own, { allow: [], deny: [] }) !== null ? own : (found ?? own);
  if (error && !license) return { ok: false, error: `upkeep: ${error}`.slice(0, 200) };
  return { ok: true, ...h, license };
}

const MONTH = 30.44 * 86_400_000;

export function healthNotes(h: HealthResult | undefined, policy: DepPolicy["health"], now = new Date()): string[] {
  if (!h?.ok) return [];
  const out: string[] = [];
  const months = h.latestAt ? (now.getTime() - Date.parse(h.latestAt)) / MONTH : 0;
  if (months >= policy.staleMonths) out.push(`no new release for ${Math.floor(months)} months: perhaps no longer maintained`);
  if (h.maintainers !== undefined && h.maintainers < policy.minMaintainers)
    out.push(h.maintainers === 1 ? "one person can publish it: one stolen account is enough" : `only ${h.maintainers} people can publish it`);
  return out;
}

/** null when there are no rules or the licence is fine. */
export function licenseVerdict(h: HealthResult | undefined, rules: DepPolicy["licenses"]): { denied: boolean; text: string } | null {
  if (!hasLicenseRules(rules)) return null;
  const license = h?.ok ? h.license : undefined;
  const ok = licenseAllowed(license, rules);
  if (ok) return null;
  return ok === false ? { denied: true, text: `licence ${license} is not allowed by the policy` } : { denied: false, text: license ? `licence could not be judged: ${license}` : "licence unknown" };
}
