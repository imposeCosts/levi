import { z } from "zod";
import { ecosystemFromOsv, ECOSYSTEMS } from "./ecosystems.js";
import { parseRange, satisfies } from "./ranges.js";
import { type Listed, sameName, sameVersion } from "./sbom.js";
import { fetchJson } from "./sources.js";

/** Advisories from osv.dev, by their id. Only ids, package names and versions are sent. */
export const ADVISORY_ID = /^(?:MAL-\d{4}-\d+|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|(?:PYSEC|GO|RUSTSEC)-\d{4}-\d+)$/i;

const Advisory = z.object({
  id: z.string(),
  summary: z.string().default(""),
  details: z.string().default(""),
  aliases: z.array(z.string()).default([]),
  published: z.string().optional(),
  database_specific: z
    .object({ cwe_ids: z.array(z.string()).optional().catch(undefined) })
    .loose()
    .optional()
    .catch(undefined),
  affected: z
    .array(
      z.object({
        package: z.object({ name: z.string(), ecosystem: z.string() }).optional(),
        versions: z.array(z.string()).default([]),
        ranges: z.array(z.object({ type: z.string(), events: z.array(z.record(z.string(), z.string())).default([]) })).default([]),
      }),
    )
    .default([]),
});
export type Advisory = z.infer<typeof Advisory>;

export async function advisory(id: string): Promise<Advisory> {
  if (!ADVISORY_ID.test(id)) throw new Error(`"${id}" is not an advisory id`);
  // OSV writes GHSA ids with small letters after the prefix.
  const spelled = /^ghsa-/i.test(id) ? `GHSA${id.slice(4).toLowerCase()}` : id.toUpperCase();
  const r = await fetchJson(`https://api.osv.dev/v1/vulns/${spelled}`);
  if (r.status === 404) throw new Error(`${spelled} is not known to osv.dev`);
  if (r.status !== 200) throw new Error(`osv.dev answered HTTP ${r.status}`);
  const a = Advisory.parse(r.data);
  // A CVE record often names no package; the advisory it is an alias of does.
  if (!a.affected.some((x) => x.package)) {
    const other = a.aliases.find((x) => /^(GHSA|MAL|PYSEC|GO|RUSTSEC)-/.test(x) && ADVISORY_ID.test(x));
    if (other) return advisory(other);
  }
  return a;
}

/** Malware and not a mistake: MAL- ids, and GitHub's malware advisories (CWE-506). */
export const isMalware = (a: Advisory) => a.id.startsWith("MAL-") || a.aliases.some((x) => x.startsWith("MAL-")) || !!a.database_specific?.cwe_ids?.includes("CWE-506");

export const purlTypeOf = (osvEcosystem: string): string | undefined => {
  const e = ecosystemFromOsv(osvEcosystem);
  return e && ECOSYSTEMS[e].purl;
};

/** Is this package version affected? Null: it is the package, but the version cannot be compared. */
export function affects(a: Advisory, p: Listed): boolean | null {
  let unsure = false;
  for (const x of a.affected) {
    if (!x.package || purlTypeOf(x.package.ecosystem) !== p.type || sameName(p.type, x.package.name) !== sameName(p.type, p.name)) continue;
    if (x.versions.some((v) => sameVersion(p.type, v) === sameVersion(p.type, p.version))) return true;
    const ranges = x.ranges.filter((r) => r.type !== "GIT");
    if (!ranges.length && !x.versions.length) return true; // the whole package
    for (const r of ranges) {
      for (const [from, end, last] of spans(r.events)) {
        const text = [from === "0" ? "" : `>=${from}`, end ? `<${end}` : "", last ? `<=${last}` : ""].filter(Boolean).join(" ");
        if (!text) return true;
        let hit: boolean | null = null;
        try {
          hit = satisfies(p.type, p.version, parseRange(text));
        } catch {
          /* a version levi cannot compare */
        }
        if (hit) return true;
        if (hit === null) unsure = true;
      }
    }
  }
  return unsure ? null : false;
}

/** introduced … fixed / last_affected, in the order they are listed. */
function spans(events: Array<Record<string, string>>): Array<[string, string?, string?]> {
  const out: Array<[string, string?, string?]> = [];
  for (const e of events) {
    if (e.introduced !== undefined) out.push([e.introduced]);
    else if (out.length && e.fixed) out[out.length - 1]![1] = e.fixed;
    else if (out.length && e.last_affected) out[out.length - 1]![2] = e.last_affected;
  }
  return out;
}

export const fixedVersions = (a: Advisory, p: Pick<Listed, "type" | "name">): string[] => [
  ...new Set(
    a.affected
      .filter((x) => x.package && purlTypeOf(x.package.ecosystem) === p.type && sameName(p.type, x.package.name) === sameName(p.type, p.name))
      .flatMap((x) => x.ranges.filter((r) => r.type !== "GIT").flatMap((r) => r.events.flatMap((e) => (e.fixed ? [e.fixed] : [])))),
  ),
];

/** Advisory ids per package version, in the order given. Throws when any part could not be asked. */
export async function advisoriesFor(list: Listed[]): Promise<string[][]> {
  const eco = (t: string) => Object.values(ECOSYSTEMS).find((e) => e.purl === t)?.osv;
  const out: string[][] = list.map(() => []);
  let todo = list.flatMap((p, i) => (eco(p.type) ? [{ i, token: undefined as string | undefined }] : []));
  for (let round = 0; todo.length; round++) {
    if (round > 50) throw new Error("osv.dev keeps answering in parts");
    const now = todo.slice(0, 1000);
    todo = todo.slice(1000);
    const r = await fetchJson<{ results?: Array<{ vulns?: Array<{ id?: unknown }>; next_page_token?: string } | null> }>("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        queries: now.map(({ i, token }) => ({ package: { name: list[i]!.name, ecosystem: eco(list[i]!.type) }, version: list[i]!.version, ...(token ? { page_token: token } : {}) })),
      }),
    });
    const results = r.data?.results;
    if (r.status !== 200 || !Array.isArray(results) || results.length !== now.length) throw new Error(`osv.dev did not answer for every package (HTTP ${r.status})`);
    results.forEach((x, k) => {
      out[now[k]!.i]!.push(...(x?.vulns ?? []).map((v) => String(v.id)).filter((id) => /^[\w:.-]{3,60}$/.test(id)));
      if (x?.next_page_token) todo.push({ i: now[k]!.i, token: x.next_page_token });
    });
  }
  return out;
}

/** Whether osv.dev can be asked about this kind of package. */
export const osvCovers = (p: Listed) => Object.values(ECOSYSTEMS).some((e) => e.purl === p.type);
