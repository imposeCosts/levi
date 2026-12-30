import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { run, which } from "../util/exec.js";
import { packageArchives } from "./contents.js";
import type { PackageRef } from "./ecosystems.js";

/**
 * Datadog GuardDog (dep-policy `guarddog`): static heuristics for what malicious packages do, run in
 * its own sandbox on the archive that levi downloaded and checked. For Go and RubyGems, which levi
 * does not download, GuardDog fetches the package itself. Its hits are indicators, not proof, so they
 * send an update to review and never block it.
 */
export type GuardDogResult =
  | { ok: true; score?: number; label?: string; risks: string[]; keys?: string[]; before?: { version: string; score?: number; fresh: string[] } }
  | { ok: false; error: string };

const ECOSYSTEM: Partial<Record<string, string>> = { npm: "npm", pypi: "pypi", go: "go", cargo: "crates", rubygems: "rubygems" };
export const guardDogCovers = (p: { ecosystem: string }) => p.ecosystem in ECOSYSTEM;

export function parseGuardDog(stdout: string): GuardDogResult {
  let j: {
    issues?: number;
    errors?: Record<string, unknown>;
    risk_score?: { score?: number; label?: string };
    risks?: Array<{ name?: string; severity?: string; file_path?: string | null; threat_rule?: string; threat_location?: string | null }>;
    results?: Record<string, unknown>;
  };
  try {
    j = JSON.parse(stdout.slice(stdout.indexOf("{")));
  } catch {
    return { ok: false, error: "no JSON result" };
  }
  if (typeof j?.risk_score?.score !== "number" && typeof j?.issues !== "number") return { ok: false, error: "unexpected result format" };
  const failed = Object.keys(j.errors ?? {});
  // Rules that failed did not check anything: that is not a clean result.
  if (failed.length) return { ok: false, error: `${failed.length} rule(s) failed: ${failed.slice(0, 5).join(", ")}` };
  // Without the folder of an archive, which can have the version in its name.
  const fileOf = (r: { file_path?: string | null; threat_location?: string | null }) => (r.file_path ?? r.threat_location?.replace(/:\d+$/, ""))?.replace(/^(package|[^/]+-\d[^/]*)\//, "");
  const unique = (l: string[]) => [...new Set(l)];
  const risks = unique((j.risks ?? []).map((r) => [r.severity, r.name ?? r.threat_rule, fileOf(r) && `in ${fileOf(r)}`].filter(Boolean).join(" ").slice(0, 160)));
  // Versions before 3 have no score, only a count of rules that matched.
  const old = j.risk_score?.score === undefined && (j.issues ?? 0) > 0;
  return { ok: true, score: j.risk_score?.score, label: j.risk_score?.label, risks: old ? Object.keys(j.results ?? {}).slice(0, 10) : risks.slice(0, 10), ...(risks.length ? { keys: risks } : {}) };
}

const cache = new Map<string, Promise<GuardDogResult>>();

export function guardDogScan(p: PackageRef): Promise<GuardDogResult> {
  const key = `${p.ecosystem}:${p.name}@${p.version}`;
  let hit = cache.get(key);
  if (!hit) {
    hit = scan(p);
    cache.set(key, hit);
  }
  return hit;
}

async function scan(p: PackageRef): Promise<GuardDogResult> {
  // GuardDog reads a path, URL or s3:// in place of a name: only plain package names get there.
  if (!/^@?[A-Za-z0-9][\w.~/-]*$/.test(p.name) || p.name.includes("..") || !/^[\w.+-]+$/.test(p.version)) return { ok: false, error: "unexpected package name or version" };
  if (!(await which("guarddog"))) return { ok: false, error: "guarddog is not installed (levi setup guarddog)" };
  if (p.ecosystem === "npm" || p.ecosystem === "pypi" || p.ecosystem === "cargo") return scanArchive(p);
  const version = p.ecosystem === "go" && !p.version.startsWith("v") ? `v${p.version}` : p.version;
  const r = await run("guarddog", [ECOSYSTEM[p.ecosystem]!, "scan", p.name, "--version", version, "--output-format=json"], { cwd: os.tmpdir(), timeoutMs: 5 * 60_000 });
  const parsed = parseGuardDog(r.stdout);
  return parsed.ok || r.exitCode === 0 ? parsed : { ok: false, error: `exit ${r.exitCode}: ${r.stderr.trim().slice(-200)}` };
}

async function scanArchive(p: PackageRef): Promise<GuardDogResult> {
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-guarddog-"));
  try {
    const all = await packageArchives(p);
    // What pip installs when it can choose.
    const a = all.find((x) => x.kind === "wheel") ?? all[0]!;
    const file = path.join(dir, a.kind === "wheel" ? "package.whl" : "package.tar.gz");
    writeFileSync(file, a.data);
    // Its sandbox may write to the whole temporary directory: give it one of its own.
    const tmp = path.join(dir, "tmp");
    mkdirSync(tmp);
    const r = await run("guarddog", [ECOSYSTEM[p.ecosystem]!, "scan", file, "--output-format=json"], { cwd: dir, timeoutMs: 5 * 60_000, env: { TMPDIR: tmp } });
    const parsed = parseGuardDog(r.stdout);
    return parsed.ok || r.exitCode === 0 ? parsed : { ok: false, error: r.timedOut ? "it took more than 5 minutes" : `exit ${r.exitCode}: ${r.stderr.trim().slice(-200)}` };
  } catch (e) {
    return { ok: false, error: (e as Error).message.slice(0, 200) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** For an update: also what the version in use already had, since that is no news. */
export async function guardDogCheck(p: PackageRef & { from?: string }): Promise<GuardDogResult> {
  const to = await guardDogScan(p);
  if (!p.from || !to.ok || !to.keys || !guardDogSignal(to)) return to;
  const old = await guardDogScan({ ...p, version: p.from });
  if (!old.ok) return to;
  const had = new Set(old.keys);
  return { ...to, before: { version: p.from, score: old.score, fresh: to.keys.filter((k) => !had.has(k)) } };
}

/** GuardDog calls scores up to 5 "low": of 67 popular packages 20 were above 3, and 9 above 5. */
export function guardDogSignal(g: GuardDogResult): string | null {
  if (!g.ok) return `GuardDog could not check it: ${g.error}`;
  if (g.score !== undefined ? g.score <= 5 : g.risks.length === 0) return null;
  // The same rules in the same files can still mean more of it.
  if (g.before && !g.before.fresh.length) return (g.score ?? 0) > (g.before.score ?? 0) ? `GuardDog risk went from ${g.before.score ?? "none"} to ${g.score} out of 10` : null;
  if (g.before) return `GuardDog risk ${g.score}/10, new since ${g.before.version}: ${g.before.fresh.slice(0, 10).join("; ")}`.slice(0, 500);
  return `GuardDog ${g.score !== undefined ? `risk ${g.score}/10` : "matches"}: ${g.risks.join("; ") || g.label || "see guarddog"}`.slice(0, 500);
}
