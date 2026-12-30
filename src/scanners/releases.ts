import { readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { fetchJson } from "../deps/sources.js";
import { run } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";
import { confine, IGNORED_DIRS } from "../util/paths.js";
import { fingerprint } from "./normalize.js";

/**
 * Releases you did not make (opt-in, `scanners.releases`): versions of your own packages on the
 * public registry that have no tag in your repository, or that lack the provenance earlier ones
 * had. Whoever steals a publishing token usually leaves exactly these traces. Sends the names of
 * packages that are not marked private to their registry.
 */
type Eco = "npm" | "pypi" | "cargo";
interface Own {
  eco: Eco;
  name: string;
}
export interface Release {
  version: string;
  at: number;
  /** npm only. */
  provenance?: boolean;
}

const NOT_SHIPPED = /(^|\/)(tests?|__tests__|fixtures?|examples?|testdata|node_modules)\//;

/** Packages this repository says it publishes. */
export function ownPackages(root: string): Own[] {
  const out = new Map<string, Own>();
  const add = (eco: Eco, name: unknown) => {
    if (typeof name === "string" && /^(@[\w.~-]+\/)?[\w.~-]+$/.test(name)) out.set(`${eco}:${name}`, { eco, name });
  };
  for (const f of visibleFiles(root) ?? []) {
    const base = path.posix.basename(f);
    if (!["package.json", "pyproject.toml", "Cargo.toml"].includes(base) || NOT_SHIPPED.test(f) || f.split("/").some((d) => IGNORED_DIRS.has(d))) continue;
    try {
      const text = readFileSync(confine(root, f), "utf8");
      if (base === "package.json") {
        const j = JSON.parse(text) as { name?: unknown; version?: unknown; private?: unknown };
        if (j && !j.private && j.version) add("npm", j.name);
      } else {
        const table = new RegExp(`^\\[${base === "Cargo.toml" ? "package" : "project"}\\]\\s*$([\\s\\S]*?)(?=^\\[|(?![\\s\\S]))`, "m").exec(text)?.[1] ?? "";
        if (/^publish\s*=\s*(false|\[)/m.test(table) || /Private\s*::/.test(table)) continue;
        add(base === "Cargo.toml" ? "cargo" : "pypi", /^name\s*=\s*["']([^"']+)["']/m.exec(table)?.[1]);
      }
    } catch {
      /* unreadable manifests are reported elsewhere */
    }
  }
  return [...out.values()];
}

/** host/owner/name of a repository address, for comparing. */
export const repoId = (url: unknown): string | undefined =>
  /^(?:git\+)?(?:https?|ssh|git):\/\/(?:[^@/]*@)?([^/:]+)(?::\d+)?\/(.+?)(?:\.git)?\/?(?:[#?].*)?$/
    .exec(typeof url === "string" ? url : "")
    ?.slice(1, 3)
    .join("/")
    .toLowerCase() ??
  /^(?:[\w-]+@)([^:/]+):(.+?)(?:\.git)?\/?$/
    .exec(typeof url === "string" ? url : "")
    ?.slice(1, 3)
    .join("/")
    .toLowerCase() ??
  (typeof url === "string" && /^(github:)?[\w.-]+\/[\w.-]+$/.test(url) ? `github.com/${url.replace(/^github:/, "")}`.toLowerCase() : undefined);

async function published(p: Own): Promise<{ releases: Release[]; repos: string[] } | null> {
  const enc = p.name.startsWith("@") ? `@${encodeURIComponent(p.name.slice(1))}` : encodeURIComponent(p.name);
  const need = async <T>(url: string): Promise<T | null> => {
    const r = await fetchJson<T>(url);
    if (r.status === 404) return null;
    if (r.status !== 200 || !r.data) throw new Error(`HTTP ${r.status}`);
    return r.data;
  };
  const repos = (list: unknown[]) => [...new Set(list.map(repoId).filter((x): x is string => !!x))];
  if (p.eco === "npm") {
    type V = { repository?: string | { url?: string }; dist?: { attestations?: unknown } };
    const d = await need<{ time?: Record<string, string>; versions?: Record<string, V> }>(`https://registry.npmjs.org/${enc}`);
    if (!d) return null;
    const vs = Object.entries(d.versions ?? {});
    return {
      releases: vs.map(([version, v]) => ({ version, at: Date.parse(d.time?.[version] ?? ""), provenance: !!v.dist?.attestations })),
      repos: repos(vs.map(([, v]) => (typeof v.repository === "string" ? v.repository : v.repository?.url))),
    };
  }
  if (p.eco === "pypi") {
    const d = await need<{ info?: { project_urls?: Record<string, string> | null; home_page?: string | null }; releases?: Record<string, Array<{ upload_time_iso_8601?: string }>> }>(
      `https://pypi.org/pypi/${enc}/json`,
    );
    if (!d) return null;
    return {
      releases: Object.entries(d.releases ?? {})
        .filter(([, f]) => f.length)
        .map(([version, f]) => ({ version, at: Math.min(...f.map((x) => Date.parse(x.upload_time_iso_8601 ?? ""))) })),
      repos: repos([...Object.values(d.info?.project_urls ?? {}), d.info?.home_page]),
    };
  }
  const d = await need<{ crate?: { repository?: string | null }; versions?: Array<{ num: string; created_at: string }> }>(`https://crates.io/api/v1/crates/${enc}`);
  return d && { releases: (d.versions ?? []).map((v) => ({ version: v.num, at: Date.parse(v.created_at) })), repos: repos([d.crate?.repository]) };
}

/** v1.2.3, 1.2.3, release-1.2.3, name@1.2.3, @scope/name@1.2.3, name-v1.2.3, name/v1.2.3 */
export function taggedVersion(tags: Set<string>, name: string, version: string): boolean {
  const short = name.replace(/^@[^/]+\//, "");
  const prefixes = ["", "v", "release-", "release/", "release-v", "release/v", ...[name, short].flatMap((n) => ["@", "@v", "-", "-v", "/", "/v", "_", "_v"].map((s) => n + s))];
  return prefixes.some((p) => tags.has(p + version));
}

export function compareReleases(p: Own, releases: Release[], tags: Set<string>): { untagged: Release[]; lostProvenance: Release[]; note?: string } {
  const all = releases.filter((r) => Number.isFinite(r.at)).sort((a, b) => a.at - b.at);
  const lostProvenance = all.filter((r, i) => r.provenance === false && all.slice(Math.max(0, i - 3), i).some((x) => x.provenance));
  const first = all.findIndex((r) => taggedVersion(tags, p.name, r.version));
  // From the first tagged release on: before that the project simply did not tag.
  const since = first < 0 ? [] : all.slice(first);
  const untagged = since.filter((r) => !taggedVersion(tags, p.name, r.version));
  if (first < 0 || untagged.length > since.length / 2) return { untagged: [], lostProvenance, note: `${p.name}: most releases have no tag, so tags cannot show which ones are yours` };
  return { untagged, lostProvenance };
}

function finding(p: Own, id: string, severity: Severity, r: Release, title: string, message: string): Finding {
  const tool = `levi-releases/${p.eco}:${p.name}`;
  return {
    fingerprint: fingerprint({ tool, ruleId: id, snippet: r.version }),
    tool,
    ruleId: id,
    category: id,
    title,
    message,
    severity,
    scannerSeverity: severity,
    fixedVersions: [],
    cwe: ["CWE-506"],
    owaspTop10: ["A03", "A08"],
    asvs: ["V15"],
    absorbed: [],
  };
}

export async function runReleases(root: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const own = ownPackages(root);
  if (!own.length) return { findings: [], tools: [] };
  const origin = repoId((await run("git", ["remote", "get-url", "origin"], { cwd: root, timeoutMs: 15_000 })).stdout.trim());
  if (!origin) return { findings: [], tools: [], note: "no usable git remote called origin" };
  // The remote's tags: a clone may lack the newest ones, which would look like foreign releases.
  const ls = await run("git", ["ls-remote", "--tags", "--refs", "origin"], { cwd: root, timeoutMs: 60_000, env: { GIT_TERMINAL_PROMPT: "0" } });
  if (ls.exitCode !== 0) return { findings: [], tools: [], note: `could not read the tags of origin (git exit ${ls.exitCode})` };
  const tags = new Set(
    ls.stdout
      .split("\n")
      .map((l) => l.split("refs/tags/")[1]?.trim())
      .filter((t): t is string => !!t),
  );

  const findings: Finding[] = [];
  const tools: string[] = [];
  const notes: string[] = [];
  for (let i = 0; i < own.length; i += 5) {
    await Promise.all(
      own.slice(i, i + 5).map(async (p) => {
        let got: Awaited<ReturnType<typeof published>>;
        try {
          got = await published(p);
        } catch (e) {
          notes.push(`${p.name}: registry not read (${(e as Error).message.slice(0, 80)})`);
          return;
        }
        if (!got) return; // never published
        if (!got.repos.some((r) => r === origin || r.startsWith(`${origin}/`))) {
          notes.push(`${p.name}: the public package of that name does not point to this repository (mark yours "private" if you do not publish it)`);
          return;
        }
        const r = compareReleases(p, got.releases, tags);
        if (r.note) notes.push(r.note);
        else tools.push(`levi-releases/${p.eco}:${p.name}`);
        for (const x of r.untagged)
          findings.push(
            finding(
              p,
              "release.no-tag",
              x.provenance ? "low" : "medium",
              x,
              `${p.name} ${x.version} was published without a tag here`,
              `The registry has had this version since ${new Date(x.at).toISOString().slice(0, 10)}, but the repository has no tag for it, as it has for your other releases. ${x.provenance ? "It carries a provenance statement, so a pipeline probably built it and only the tag failed; an attacker inside the pipeline would leave the same picture. " : ""}If nobody on the team published it, treat it as an attack: take the version down, revoke all publishing tokens and check who can publish.`,
            ),
          );
        for (const x of r.lostProvenance)
          findings.push(
            finding(
              p,
              "release.lost-provenance",
              "medium",
              x,
              `${p.name} ${x.version} has no provenance, earlier releases do`,
              `Your pipeline adds provenance, so this version (${new Date(x.at).toISOString().slice(0, 10)}) was probably published by hand or by someone else. Check who published it, and let the registry accept only trusted publishing.`,
            ),
          );
      }),
    );
  }
  return { findings, tools, ...(notes.length ? { note: notes.join("; ").slice(0, 600) } : {}) };
}
