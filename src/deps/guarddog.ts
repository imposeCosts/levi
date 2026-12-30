import os from "node:os";
import { run, which } from "../util/exec.js";
import type { PackageRef } from "./ecosystems.js";

/**
 * Datadog GuardDog (optional, dep-policy `guarddog: true`): downloads a package and runs static
 * and metadata heuristics on it, in its own sandbox. Its hits are indicators, not proof, so they
 * send an update to review and never block it.
 */
export type GuardDogResult = { ok: true; score?: number; label?: string; risks: string[] } | { ok: false; error: string };

const ECOSYSTEM: Partial<Record<string, string>> = { npm: "npm", pypi: "pypi", go: "go", cargo: "crates", rubygems: "rubygems" };
export const guardDogCovers = (p: { ecosystem: string }) => p.ecosystem in ECOSYSTEM;

export function parseGuardDog(stdout: string): GuardDogResult {
  let j: {
    issues?: number;
    errors?: Record<string, unknown>;
    risk_score?: { score?: number; label?: string };
    risks?: Array<{ name?: string; severity?: string; file_path?: string; threat_rule?: string }>;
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
  const risks = (j.risks ?? []).map((r) => [r.severity, r.name ?? r.threat_rule, r.file_path && `in ${r.file_path}`].filter(Boolean).join(" ").slice(0, 160));
  // Versions before 3 have no score, only a count of rules that matched.
  const old = j.risk_score?.score === undefined && (j.issues ?? 0) > 0;
  return { ok: true, score: j.risk_score?.score, label: j.risk_score?.label, risks: old ? Object.keys(j.results ?? {}).slice(0, 10) : risks.slice(0, 10) };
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
  if (!(await which("guarddog"))) return { ok: false, error: "guarddog is not installed (uv tool install guarddog)" };
  const version = p.ecosystem === "go" && !p.version.startsWith("v") ? `v${p.version}` : p.version;
  const r = await run("guarddog", [ECOSYSTEM[p.ecosystem]!, "scan", p.name, "--version", version, "--output-format=json"], { cwd: os.tmpdir(), timeoutMs: 5 * 60_000 });
  const parsed = parseGuardDog(r.stdout);
  return parsed.ok || r.exitCode === 0 ? parsed : { ok: false, error: `exit ${r.exitCode}: ${r.stderr.trim().slice(-200)}` };
}

/** Risk scores above 3 are GuardDog's "medium" and "high"; below that, benign packages are common. */
export function guardDogSignal(g: GuardDogResult): string | null {
  if (!g.ok) return `GuardDog could not check it: ${g.error}`;
  if (g.score !== undefined ? g.score <= 3 : g.risks.length === 0) return null;
  return `GuardDog ${g.score !== undefined ? `risk ${g.score}/10` : "matches"}: ${g.risks.join("; ") || g.label || "see guarddog"}`.slice(0, 500);
}
