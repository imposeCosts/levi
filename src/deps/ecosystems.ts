import type { EcosystemId } from "../config/schema.js";

export interface EcosystemInfo {
  id: EcosystemId;
  /** OSV ecosystem name. */
  osv: string;
  /** deps.dev system name, if deps.dev covers it. */
  depsDev?: string;
  /** PURL type (also what Socket uses). */
  purl: string;
  /** GitHub advisory ecosystem name. */
  ghsa: string;
}

export const ECOSYSTEMS: Record<EcosystemId, EcosystemInfo> = {
  npm: { id: "npm", osv: "npm", depsDev: "NPM", purl: "npm", ghsa: "npm" },
  pypi: { id: "pypi", osv: "PyPI", depsDev: "PYPI", purl: "pypi", ghsa: "pip" },
  go: { id: "go", osv: "Go", depsDev: "GO", purl: "golang", ghsa: "go" },
  cargo: { id: "cargo", osv: "crates.io", depsDev: "CARGO", purl: "cargo", ghsa: "rust" },
  maven: { id: "maven", osv: "Maven", depsDev: "MAVEN", purl: "maven", ghsa: "maven" },
  nuget: { id: "nuget", osv: "NuGet", depsDev: "NUGET", purl: "nuget", ghsa: "nuget" },
  rubygems: { id: "rubygems", osv: "RubyGems", depsDev: "RUBYGEMS", purl: "gem", ghsa: "rubygems" },
  packagist: { id: "packagist", osv: "Packagist", purl: "composer", ghsa: "composer" },
};

const OSV_TO_ID: Record<string, EcosystemId> = Object.fromEntries(
  Object.values(ECOSYSTEMS).map((e) => [e.osv.toLowerCase(), e.id]),
);

export function ecosystemFromOsv(name: string): EcosystemId | undefined {
  return OSV_TO_ID[name.toLowerCase().split(":")[0] ?? ""];
}

export interface PackageRef {
  ecosystem: EcosystemId;
  name: string;
  version: string;
}

/** Package URL per the purl spec. Maven "group:artifact" -> "group/artifact". */
export function toPurl(p: PackageRef): string {
  const e = ECOSYSTEMS[p.ecosystem];
  let name = p.name;
  if (p.ecosystem === "maven") name = p.name.replace(":", "/");
  const encoded = name
    .split("/")
    .map((seg, i, arr) => (i === 0 && seg.startsWith("@") && arr.length > 1 ? `%40${encodeURIComponent(seg.slice(1))}` : encodeURIComponent(seg)))
    .join("/");
  return `pkg:${e.purl}/${encoded}@${encodeURIComponent(p.version)}`;
}

/** Parse "pkg:npm/%40scope/name@1.2.3" back into a PackageRef. */
export function fromPurl(purl: string): PackageRef {
  const m = /^pkg:([^/]+)\/(.+)@([^@?#]+)/.exec(purl);
  if (!m) throw new Error(`not a versioned purl: ${purl}`);
  const [, type, rawName, rawVersion] = m;
  const eco = Object.values(ECOSYSTEMS).find((e) => e.purl === type);
  if (!eco) throw new Error(`unsupported purl type: ${type}`);
  let name = decodeURIComponent(rawName!);
  if (eco.id === "maven") name = name.replace("/", ":");
  return { ecosystem: eco.id, name, version: decodeURIComponent(rawVersion!) };
}

export const pkgKey = (p: { ecosystem: string; name: string }) => `${p.ecosystem}:${p.name}`;
