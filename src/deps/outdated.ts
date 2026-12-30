import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { EcosystemId } from "../config/schema.js";
import { compareVersions } from "./candidates.js";
import type { Candidate } from "./evidence.js";
import { readLockfiles } from "./lockfile.js";

/**
 * Outdated direct dependencies for ecosystems without a cheap local "outdated" command (or whose
 * command needs the packages installed): Python, Rust, Ruby and PHP. Direct dependencies come
 * from the manifest, the versions in use from the lockfile (or an exact pin), and the versions
 * available from the public registry. Only package names are sent.
 */

const STABLE = /^\d+(\.\d+)*$/;

/** Direct dependency names declared in the manifests at `root`, per ecosystem. */
export function directDependencies(root: string): Partial<Record<EcosystemId, Map<string, string | undefined>>> {
  const read = (f: string) => (existsSync(path.join(root, f)) ? readFileSync(path.join(root, f), "utf8") : null);
  const out: Partial<Record<EcosystemId, Map<string, string | undefined>>> = {};
  const add = (eco: EcosystemId, name: string, pin?: string) => {
    const m = (out[eco] ??= new Map());
    if (!m.has(name)) m.set(name, pin);
  };

  // Python: requirements*.txt and pyproject [project].dependencies / [tool.poetry.dependencies]
  for (const f of existsSync(root) ? readdirSync(root).filter((x) => /^requirements.*\.txt$/.test(x)) : []) {
    for (const line of read(f)!.split("\n")) {
      const m = /^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+))?/.exec(line);
      if (m && !line.trim().startsWith("-") && !line.trim().startsWith("#")) add("pypi", m[1]!.toLowerCase(), m[2]);
    }
  }
  const py = read("pyproject.toml");
  if (py) {
    const deps = /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(py)?.[1] ?? "";
    for (const m of deps.matchAll(/["']([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+))?/g)) add("pypi", m[1]!.toLowerCase(), m[2]);
    const poetry = /^\[tool\.poetry\.dependencies\]\s*\n([\s\S]*?)(?:^\[|$(?![\s\S]))/m.exec(py)?.[1] ?? "";
    for (const m of poetry.matchAll(/^([A-Za-z0-9][\w.-]*)\s*=/gm)) if (m[1]!.toLowerCase() !== "python") add("pypi", m[1]!.toLowerCase());
  }

  // Rust: [dependencies], [dev-dependencies], [build-dependencies] in Cargo.toml
  const cargo = read("Cargo.toml");
  if (cargo) {
    for (const sec of cargo.matchAll(/^\[(?:dev-|build-)?dependencies\]\s*\n([\s\S]*?)(?=^\[|(?![\s\S]))/gm)) {
      for (const m of sec[1]!.matchAll(/^([A-Za-z0-9_-]+)\s*=/gm)) add("cargo", m[1]!);
    }
  }

  // Ruby: gem "name" lines in the Gemfile
  const gemfile = read("Gemfile");
  if (gemfile) for (const m of gemfile.matchAll(/^\s*gem\s+["']([\w.-]+)["']/gm)) add("rubygems", m[1]!);

  // PHP: require / require-dev in composer.json, minus platform packages
  const composer = read("composer.json");
  if (composer) {
    try {
      const j = JSON.parse(composer) as { require?: Record<string, string>; "require-dev"?: Record<string, string> };
      for (const name of Object.keys({ ...j.require, ...j["require-dev"] })) if (name.includes("/")) add("packagist", name);
    } catch {
      /* not JSON */
    }
  }
  return out;
}

/** The update to propose: the newest stable version, or the newest in the same major when not `latest`. */
export function pickUpdate(current: string, available: string[], latest: boolean): string | undefined {
  const stable = available.filter((v) => STABLE.test(v.replace(/^v/, ""))).map((v) => v.replace(/^v/, ""));
  const major = current.split(".")[0];
  // 0.x: a minor bump is breaking, so "same major" means the same 0.minor.
  const sameLine = (v: string) => (major === "0" ? v.split(".").slice(0, 2).join(".") === current.split(".").slice(0, 2).join(".") : v.split(".")[0] === major);
  const pool = latest ? stable : stable.filter(sameLine);
  const best = pool.sort(compareVersions).at(-1);
  return best && compareVersions(best, current) > 0 ? best : undefined;
}

type Fetch = typeof fetch;
const UA = { "user-agent": "levi-security-cli (dependency update check)", accept: "application/json" };

/** Every published version of a package, from its registry. Null on any error. */
export async function registryVersions(eco: EcosystemId, name: string, fetcher: Fetch = fetch): Promise<string[] | null> {
  const get = async (url: string) => {
    const r = await fetcher(url, { headers: UA, signal: AbortSignal.timeout(20_000) });
    return r.ok ? r : null;
  };
  try {
    switch (eco) {
      case "pypi": {
        const r = await get(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
        const j = r ? ((await r.json()) as { releases?: Record<string, Array<{ yanked?: boolean }>> }) : null;
        return j?.releases
          ? Object.entries(j.releases)
              .filter(([, files]) => files.length && !files.every((f) => f.yanked))
              .map(([v]) => v)
          : null;
      }
      case "cargo": {
        // Sparse index: one JSON line per version.
        const n = name.toLowerCase();
        const prefix = n.length <= 2 ? `${n.length}` : n.length === 3 ? `3/${n[0]}` : `${n.slice(0, 2)}/${n.slice(2, 4)}`;
        const r = await get(`https://index.crates.io/${prefix}/${n}`);
        if (!r) return null;
        return (await r.text())
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as { vers: string; yanked?: boolean })
          .filter((v) => !v.yanked)
          .map((v) => v.vers);
      }
      case "rubygems": {
        const r = await get(`https://rubygems.org/api/v1/versions/${encodeURIComponent(name)}.json`);
        return r ? ((await r.json()) as Array<{ number: string; prerelease?: boolean }>).filter((v) => !v.prerelease).map((v) => v.number) : null;
      }
      case "packagist": {
        if (!/^[\w.-]+\/[\w.-]+$/.test(name)) return null;
        const r = await get(`https://repo.packagist.org/p2/${name}.json`);
        const j = r ? ((await r.json()) as { packages?: Record<string, Array<{ version: string }>> }) : null;
        return j?.packages?.[name]?.map((v) => v.version.replace(/^v/, "")) ?? null;
      }
      default:
        return null;
    }
  } catch {
    return null;
  }
}

/** Outdated direct dependencies for pypi, cargo, rubygems and packagist. */
export async function registryOutdated(root: string, latest: boolean, fetcher?: Fetch): Promise<{ candidates: Candidate[]; unknown: string[] }> {
  const direct = directDependencies(root);
  const locked = readLockfiles(root);
  const candidates: Candidate[] = [];
  const unknown: string[] = [];
  for (const eco of ["pypi", "cargo", "rubygems", "packagist"] as const) {
    const names = direct[eco];
    if (!names?.size) continue;
    const jobs = [...names].map(([name, pin]) => async () => {
      const norm = (s: string) => (eco === "pypi" ? s.toLowerCase().replace(/[-_.]+/g, "-") : s);
      const current = locked.find((p) => p.ecosystem === eco && norm(p.name) === norm(name))?.version ?? pin;
      if (!current) return;
      const versions = await registryVersions(eco, name, fetcher);
      if (!versions) {
        unknown.push(`${eco}:${name}`);
        return;
      }
      const to = pickUpdate(current, versions, latest);
      if (to) candidates.push({ ecosystem: eco, name, version: to, from: current, reason: "outdated" });
    });
    // A few at a time: be polite to public registries.
    for (let i = 0; i < jobs.length; i += 8) await Promise.all(jobs.slice(i, i + 8).map((job) => job()));
  }
  return { candidates, unknown };
}
