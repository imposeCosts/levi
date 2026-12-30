import { ECOSYSTEMS } from "./ecosystems.js";

/** A package as SBOMs name it. `type` is the purl type (npm, pypi, golang, deb, ...), wider than what levi gates. */
export interface Listed {
  type: string;
  name: string;
  version: string;
}

const decode = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

/** Parse a purl of any type; the version may be missing. Null when it is not a purl. */
export function parsePurl(purl: string): { type: string; name: string; version?: string } | null {
  const m = /^pkg:([A-Za-z][\w.+-]*)\/([^?#]+)/.exec(purl);
  if (!m) return null;
  const type = m[1]!.toLowerCase();
  const rest = m[2]!.replace(/\/+$/, "");
  // The version follows the last "@", unless that one starts an unencoded npm scope.
  const at = rest.lastIndexOf("@");
  const hasVersion = at > 0 && !rest.slice(at).includes("/");
  let name = decode(hasVersion ? rest.slice(0, at) : rest);
  if (type === "maven") name = name.replace(/\/(?=[^/]*$)/, ":");
  const version = hasVersion ? decode(rest.slice(at + 1)) : undefined;
  return { type, name, ...(version ? { version } : {}) };
}

/** Names that mean the same package: PyPI ignores case and separators; Go versions may start with v. */
export const sameName = (type: string, name: string) =>
  type === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : ["npm", "nuget", "composer", "github"].includes(type) ? name.toLowerCase() : name;
export const sameVersion = (type: string, v: string) => (type === "golang" || type === "composer" ? v.replace(/^v/, "") : v);
export const listedKey = (p: Pick<Listed, "type" | "name">) => `${p.type}:${sameName(p.type, p.name)}`;

export const purlType = (ecosystem: keyof typeof ECOSYSTEMS) => ECOSYSTEMS[ecosystem].purl;

type Cdx = { purl?: string; components?: Cdx[] };

/** Packages in a CycloneDX or SPDX 2.x JSON document. Throws when it is neither: "no packages" must mean that. */
export function readSbom(text: string): { format: string; created?: string; packages: Listed[]; unnamed: number } {
  const j = JSON.parse(text) as {
    bomFormat?: string;
    specVersion?: string;
    metadata?: { timestamp?: string };
    components?: Cdx[];
    spdxVersion?: string;
    creationInfo?: { created?: string };
    packages?: Array<{ externalRefs?: Array<{ referenceType?: string; referenceLocator?: string }> }>;
  } | null;
  const purls: Array<string | undefined> = [];
  let format: string;
  let created: string | undefined;
  if (j?.bomFormat === "CycloneDX") {
    format = `CycloneDX ${j.specVersion ?? ""}`.trim();
    created = j.metadata?.timestamp;
    const walk = (list: Cdx[] | undefined) => {
      for (const c of Array.isArray(list) ? list : []) {
        purls.push(c.purl);
        walk(c.components);
      }
    };
    walk(j.components);
  } else if (typeof j?.spdxVersion === "string" && Array.isArray(j.packages)) {
    format = j.spdxVersion;
    created = j.creationInfo?.created;
    for (const p of j.packages) purls.push(p.externalRefs?.find((r) => r.referenceType === "purl")?.referenceLocator);
  } else throw new Error("not a CycloneDX or SPDX 2.x JSON document");

  const packages = new Map<string, Listed>();
  let unnamed = 0;
  for (const purl of purls) {
    const p = purl ? parsePurl(purl) : null;
    if (!p?.version) unnamed++; // the project itself, a file, an operating system
    else packages.set(`${p.type}:${p.name}@${p.version}`, { ...p, version: p.version });
  }
  return { format, created, packages: [...packages.values()], unnamed };
}

export interface ListDiff {
  added: Listed[];
  removed: Listed[];
  changed: Array<{ type: string; name: string; from: string[]; to: string[] }>;
}

export function diffLists(before: Listed[], after: Listed[]): ListDiff {
  const group = (list: Listed[]) => {
    const m = new Map<string, { p: Listed; versions: Set<string> }>();
    for (const p of list) {
      const g = m.get(listedKey(p)) ?? { p, versions: new Set<string>() };
      g.versions.add(sameVersion(p.type, p.version));
      m.set(listedKey(p), g);
    }
    return m;
  };
  const [a, b] = [group(before), group(after)];
  const out: ListDiff = { added: [], removed: [], changed: [] };
  const each = (g: { p: Listed; versions: Set<string> }) => [...g.versions].map((version) => ({ ...g.p, version }));
  for (const [k, g] of b) {
    const old = a.get(k);
    if (!old) out.added.push(...each(g));
    else if (g.versions.size !== old.versions.size || [...g.versions].some((v) => !old.versions.has(v)))
      out.changed.push({ type: g.p.type, name: g.p.name, from: [...old.versions].sort(), to: [...g.versions].sort() });
  }
  for (const [k, g] of a) if (!b.has(k)) out.removed.push(...each(g));
  const by = (x: { type: string; name: string }, y: { type: string; name: string }) => x.type.localeCompare(y.type) || x.name.localeCompare(y.name);
  out.added.sort(by);
  out.removed.sort(by);
  out.changed.sort(by);
  return out;
}
