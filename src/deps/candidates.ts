import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, ProjectFacts } from "../config/schema.js";
import { run, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { ecosystemFromOsv } from "./ecosystems.js";
import type { Candidate } from "./evidence.js";
import { registryOutdated } from "./outdated.js";

/** Loose version compare: numeric segments first, then lexical. Good enough to pick a fixed version. */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.+-]/);
  const pb = b.replace(/^v/, "").split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "0";
    const y = pb[i] ?? "0";
    const nx = Number(x);
    const ny = Number(y);
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx - ny;
    } else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** Smallest fixed version above the current one: the least disruptive fix. */
export function pickFixVersion(current: string | undefined, fixed: string[]): string | undefined {
  const sorted = [...fixed].sort(compareVersions);
  return current ? sorted.find((v) => compareVersions(v, current) > 0) : sorted[0];
}

/** One candidate per vulnerable package, from osv-scanner findings. */
export function vulnerableCandidates(findings: Finding[]): Candidate[] {
  const out = new Map<string, Candidate>();
  for (const f of findings) {
    if (!f.packageName) continue;
    const eco = ecosystemFromOsv(/\(([^()]+)\)\s*$/.exec(f.message)?.[1] ?? "");
    if (!eco) continue;
    const malicious = f.category === "malicious-package";
    const target = pickFixVersion(f.packageVersion, f.fixedVersions);
    if (!target && !malicious) continue;
    const key = `${eco}:${f.packageName}`;
    const prev = out.get(`${key}@${f.file ? path.posix.dirname(f.file) : "."}`);
    const version = target ?? "";
    if (prev && compareVersions(prev.version, version) >= 0) {
      prev.fixesSevere ||= f.severity === "critical" || f.severity === "high";
      continue;
    }
    const dir = f.file ? path.posix.dirname(f.file) : ".";
    out.set(`${key}@${dir}`, {
      dir,
      ecosystem: eco,
      name: f.packageName,
      version,
      from: f.packageVersion,
      reason: "vulnerability",
      fixesSevere: f.severity === "critical" || f.severity === "high" || prev?.fixesSevere,
      fromMalicious: malicious || prev?.fromMalicious,
    });
  }
  // A malicious package with no fixed version must be removed by a person.
  return [...out.values()];
}

/** Outdated direct dependencies, where the ecosystem has a cheap way to ask. */
export async function outdatedCandidates(root: string, project: ProjectFacts, latest: boolean): Promise<Candidate[]> {
  const out: Candidate[] = [];
  const pms = new Set(project.packageManagers);

  if (existsSync(path.join(root, "package.json"))) {
    const pm = pms.has("pnpm") ? "pnpm" : pms.has("yarn") ? "yarn" : "npm";
    if (pm === "yarn") {
      log.warn("outdated check for yarn is not implemented yet; use --vulnerable");
    } else if (await which(pm)) {
      const args = pm === "pnpm" ? ["outdated", "--format", "json"] : ["outdated", "--json"];
      const r = await run(pm, args, { cwd: root, timeoutMs: 120_000, keepEnv: ["NPM_TOKEN", "NODE_AUTH_TOKEN"] });
      try {
        const j = JSON.parse(r.stdout || "{}") as Record<string, { current?: string; wanted?: string; latest?: string }>;
        for (const [name, v] of Object.entries(j)) {
          const to = latest ? v.latest : v.wanted;
          if (v.current && to && to !== v.current) out.push({ ecosystem: "npm", name, version: to, from: v.current, reason: "outdated" });
        }
      } catch {
        log.warn(`${pm} outdated returned no JSON`);
      }
    }
  }

  if (existsSync(path.join(root, "go.mod")) && (await which("go"))) {
    const r = await run("go", ["list", "-m", "-u", "-json", "all"], { cwd: root, timeoutMs: 300_000 });
    // Output is a stream of JSON objects, not an array.
    for (const chunk of r.stdout.split(/\n(?=\{)/)) {
      try {
        const m = JSON.parse(chunk) as { Path: string; Version?: string; Update?: { Version: string }; Indirect?: boolean; Main?: boolean };
        if (m.Main || m.Indirect || !m.Update || !m.Version) continue;
        out.push({ ecosystem: "go", name: m.Path, version: m.Update.Version.replace(/^v/, ""), from: m.Version.replace(/^v/, ""), reason: "outdated" });
      } catch {
        /* skip */
      }
    }
  }

  const viaRegistry = project.ecosystems.filter((e) => e === "pypi" || e === "cargo" || e === "rubygems" || e === "packagist");
  if (viaRegistry.length) {
    const { candidates, unknown } = await registryOutdated(root, latest);
    out.push(...candidates);
    if (unknown.length) log.warn(`could not look up ${unknown.length} package(s) in their registry: ${unknown.slice(0, 5).join(", ")}${unknown.length > 5 ? " …" : ""}`);
  }
  const unsupported = project.ecosystems.filter((e) => e !== "npm" && e !== "go" && !(viaRegistry as string[]).includes(e));
  if (unsupported.length) log.warn(`--outdated is not implemented for ${unsupported.join(", ")} yet; vulnerable packages there are still handled`);
  return out;
}

export function isDirectNpmDependency(root: string, name: string): boolean {
  try {
    const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
    return [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies].some((d) => d && name in d);
  } catch {
    return false;
  }
}
