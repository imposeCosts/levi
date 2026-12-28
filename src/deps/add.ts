import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { DepPolicy, EcosystemId } from "../config/schema.js";
import { type ApplyResult, execWith } from "./apply.js";
import { needsBuild, NO_BUILD } from "./build-lock.js";
import { compareVersions } from "./candidates.js";
import type { Candidate } from "./evidence.js";

/** Package managers levi can add a new package with: each can change its lockfile without installing or running anything. */
export type Manager = "npm" | "pnpm" | "uv";
export const MANAGERS: Record<Manager, { ecosystem: EcosystemId; lock: string; manifest: string }> = {
  pnpm: { ecosystem: "npm", lock: "pnpm-lock.yaml", manifest: "package.json" },
  npm: { ecosystem: "npm", lock: "package-lock.json", manifest: "package.json" },
  uv: { ecosystem: "pypi", lock: "uv.lock", manifest: "pyproject.toml" },
};

/** The package manager of `dir` for this ecosystem. Throws when there is none levi can use. */
export function managerOf(dir: string, eco: EcosystemId): Manager {
  const has = (f: string) => existsSync(path.join(dir, f));
  const found = (Object.keys(MANAGERS) as Manager[]).filter((m) => MANAGERS[m].ecosystem === eco && has(MANAGERS[m].lock) && has(MANAGERS[m].manifest));
  if (found.length > 1) throw new Error(`both ${found.map((m) => MANAGERS[m].lock).join(" and ")} are here: delete the one this project does not use`);
  if (found[0]) return found[0];
  const other = eco === "npm" ? ["yarn.lock", "bun.lock", "bun.lockb", "npm-shrinkwrap.json"].find(has) : eco === "pypi" ? ["poetry.lock", "Pipfile.lock", "pdm.lock"].find(has) : undefined;
  throw new Error(
    other || (eco !== "npm" && eco !== "pypi")
      ? `levi deps install works with npm, pnpm and uv, not with ${other ?? eco}: use \`levi deps check\` on the version you want, add it by hand, then run \`levi deps diff HEAD\``
      : `no ${eco === "npm" ? "package-lock.json or pnpm-lock.yaml" : "uv.lock"} in ${dir}: point -C at the directory that has it, or create it first (${eco === "npm" ? "npm install --package-lock-only, or pnpm install --lockfile-only" : "uv lock"})`,
  );
}

const STABLE = /^\d+(\.\d+)*$/;

async function getJson<T>(url: string, name: string): Promise<T | null> {
  const r = await fetch(url, { headers: { "user-agent": "levi-security-cli", accept: "application/json" }, signal: AbortSignal.timeout(20_000) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`${new URL(url).host} answered HTTP ${r.status} for ${name}`);
  return (await r.json()) as T;
}

async function npmVersions(name: string): Promise<{ versions: Record<string, { deprecated?: unknown }>; time: Record<string, string>; latest?: string }> {
  const j = await getJson<{ time?: Record<string, string>; "dist-tags"?: { latest?: string }; versions?: Record<string, { deprecated?: unknown }> }>(
    `https://registry.npmjs.org/${name.startsWith("@") ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)}`,
    name,
  );
  return { versions: j?.versions ?? {}, time: j?.time ?? {}, latest: j?.["dist-tags"]?.latest };
}

/** The newest stable version that is at least `days` old, else the newest one (which the gate then holds). Null: not found. */
export async function versionToInstall(eco: EcosystemId, name: string, days: number, now = Date.now()): Promise<string | null> {
  let all: Array<{ v: string; at?: string }>;
  if (eco === "npm") {
    const { versions, time, latest } = await npmVersions(name);
    all = Object.entries(versions)
      // Newer than "latest": the maintainers do not hand it out yet.
      .filter(([v, x]) => !x.deprecated && !(latest && compareVersions(v, latest) > 0))
      .map(([v]) => ({ v, at: time[v] }));
  } else {
    const j = await getJson<{ releases?: Record<string, Array<{ yanked?: boolean; upload_time_iso_8601?: string }>> }>(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`, name);
    all = Object.entries(j?.releases ?? {})
      .filter(([, files]) => files.some((f) => !f.yanked))
      .map(([v, files]) => ({ v, at: files.map((f) => f.upload_time_iso_8601 ?? "").sort()[0] }));
  }
  const stable = all.filter((x) => STABLE.test(x.v)).sort((a, b) => compareVersions(b.v, a.v));
  const old = stable.find((x) => x.at && now - Date.parse(x.at) >= days * 86_400_000);
  return (old ?? stable[0])?.v ?? null;
}

/**
 * The smallest fixed version can be one its makers withdrew the same day. Then take the next stable
 * version of the same major line that is not deprecated. npm only; when the registry does not
 * answer, or has nothing better, the version stays and the gate reports it as deprecated.
 */
export async function supportedVersion(eco: EcosystemId, name: string, version: string): Promise<string> {
  if (eco !== "npm" || !STABLE.test(version)) return version;
  try {
    const { versions, latest } = await npmVersions(name);
    if (!versions[version]?.deprecated) return version;
    const major = version.split(".")[0];
    const next = Object.keys(versions)
      .filter((v) => STABLE.test(v) && !versions[v]!.deprecated && v.split(".")[0] === major && compareVersions(v, version) > 0 && !(latest && compareVersions(v, latest) > 0))
      .sort(compareVersions)[0];
    return next ?? version;
  } catch {
    return version;
  }
}

type Policy = Pick<DepPolicy, "safeChain" | "cooldownDays">;

/** Add `c` to the manifest and lockfile in `cwd`. Nothing is installed, and nothing of the package runs. */
export async function addPackage(cwd: string, c: Candidate, m: Manager, dev: boolean, policy: Policy): Promise<ApplyResult> {
  const exec = (args: string[]) => execWith(policy.safeChain, cwd, m, args);
  if (m === "uv") {
    const r = await exec(["add", `${c.name}==${c.version}`, "--no-sync", NO_BUILD, ...(dev ? ["--dev"] : [])]);
    return !r.applied && needsBuild(r.detail) ? { applied: false, detail: `${c.name}, or something it needs, has no wheel: building it would run its code, which levi does not do here` } : r;
  }
  const args =
    m === "pnpm"
      ? ["add", `${c.name}@${c.version}`, "--ignore-scripts", "--lockfile-only", ...(dev ? ["--save-dev"] : [])]
      : ["install", `${c.name}@${c.version}`, "--ignore-scripts", "--package-lock-only", "--no-audit", "--no-fund", ...(dev ? ["--save-dev"] : [])];
  // Without this they take the newest versions of what the package needs, which the gate would hold.
  const minutes = policy.cooldownDays * 1440;
  let wait: string[] = [];
  if (policy.cooldownDays > 0 && m === "npm") wait = [`--before=${new Date(Date.now() - minutes * 60_000).toISOString()}`];
  if (policy.cooldownDays > 0 && m === "pnpm") {
    const own = await execWith(false, cwd, "pnpm", ["config", "get", "minimumReleaseAge"], true);
    // Never shorter than what the project or you already ask for.
    if (!(Number(own.detail) >= minutes)) wait = [`--config.minimumReleaseAge=${minutes}`];
  }
  const files = [MANAGERS[m].manifest, MANAGERS[m].lock].map((f) => path.join(cwd, f));
  const was = files.map((f) => readFileSync(f, "utf8"));
  const first = await exec([...args, ...wait]);
  if (first.applied || !wait.length || files.some((f, i) => !existsSync(f) || readFileSync(f, "utf8") !== was[i])) return first;
  // Something the project already has may be younger than that: the gate still looks at whatever comes in.
  return exec(args);
}

/** Install what the lockfile in `cwd` names, without install scripts, and without removing what is there. */
export function installLocked(cwd: string, m: Manager, safeChain: boolean): Promise<ApplyResult> {
  const args = {
    // Not `npm ci`: it deletes node_modules first, with everything your own installs have built there.
    npm: ["install", "--ignore-scripts", "--no-audit", "--no-fund"],
    pnpm: ["install", "--frozen-lockfile", "--ignore-scripts"],
    uv: ["sync", "--frozen", "--inexact", NO_BUILD, "--no-install-workspace"],
  }[m];
  return execWith(safeChain, cwd, m, args);
}
