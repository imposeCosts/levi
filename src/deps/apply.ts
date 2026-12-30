import { existsSync, lstatSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { DepPolicy } from "../config/schema.js";
import { inProject } from "../agents/project-box.js";
import { type RunResult, which } from "../util/exec.js";
import { lockedPackages } from "./lock-sources.js";
import { readLockfiles } from "./lockfile.js";
import { compareVersions, isDirectNpmDependency } from "./candidates.js";
import type { Candidate } from "./evidence.js";
import { lockInSandbox, NO_BUILD, needsBuild } from "./build-lock.js";

export interface ApplyResult {
  applied: boolean;
  detail: string;
}

const NPM_ENV = ["NPM_TOKEN", "NODE_AUTH_TOKEN"];

/** Package managers that Aikido Safe Chain can wrap (`safe-chain npm install ...`). */
const SAFE_CHAIN = new Set(["npm", "pnpm", "yarn", "bun", "uv", "poetry"]);

/** `answer`: what the command printed is the detail. */
export async function execWith(safeChain: boolean, cwd: string, cmd: string, args: string[], answer = false): Promise<ApplyResult> {
  if (!(await which(cmd))) return { applied: false, detail: `${cmd} not installed` };
  const wrap = safeChain && SAFE_CHAIN.has(cmd);
  if (wrap && !(await which("safe-chain"))) return { applied: false, detail: "dep-policy.yaml turns on safeChain, but safe-chain is not on PATH (https://github.com/AikidoSec/safe-chain)" };
  let r: RunResult;
  try {
    r = await inProject(cwd, wrap ? ["safe-chain", cmd, ...args] : [cmd, ...args], { timeoutMs: 15 * 60_000, keepEnv: NPM_ENV });
  } catch (e) {
    return { applied: false, detail: `${cmd} was not run: ${(e as Error).message}` };
  }
  return r.exitCode === 0
    ? { applied: true, detail: answer ? r.stdout.trim() : `${cmd} ${args.join(" ")}` }
    : { applied: false, detail: `${cmd} ${args.join(" ")} failed: ${gist(r.stderr || r.stdout)}` };
}

const has = (cwd: string, f: string) => existsSync(path.join(cwd, f));

/** What a failed package manager said, without uv's lists of every version it tried. */
export function gist(output: string): string {
  if (needsBuild(output)) return output.slice(-600); // the caller looks for this
  const flat = output.replace(/^[\s│×╰─▶]+/gm, "").replace(/\s+/g, " ");
  const because = /No solution found/.test(flat) ? /Because (.+?), we can conclude/.exec(flat)?.[1] : undefined;
  return because ? `no version fits: ${because.slice(0, 400)}` : output.slice(-600);
}

/**
 * Apply one allowed update in the worktree. Lifecycle/install scripts are
 * always disabled: nothing from the new package runs during the update.
 */
export async function applyUpdate(cwd: string, c: Candidate, policy?: Pick<DepPolicy, "safeChain"> & { cooldownDays?: number }): Promise<ApplyResult> {
  const exec = (dir: string, cmd: string, args: string[]) => execWith(!!policy?.safeChain, dir, cmd, args);
  const spec = `${c.name}@${c.version}`;
  switch (c.ecosystem) {
    case "npm": {
      if (!isDirectNpmDependency(cwd, c.name)) {
        const inRange = await updateTransitive(cwd, c, exec, policy?.cooldownDays ?? 0);
        if (inRange) return inRange;
        if (
          c.from &&
          has(cwd, "pnpm-lock.yaml") &&
          has(cwd, "package-lock.json") &&
          !lockedPackages("pnpm-lock.yaml", readFileSync(path.join(cwd, "pnpm-lock.yaml"), "utf8")).some((p) => p.name === c.name && p.version === c.from)
        )
          return { applied: false, detail: `only package-lock.json has ${c.name} ${c.from}, next to a pnpm-lock.yaml without it: delete package-lock.json if this project uses pnpm` };
        return { applied: false, detail: `${c.name} is transitive: add an "overrides" (npm) / "pnpm.overrides" / "resolutions" (yarn) entry pinning ${c.version}, then re-run` };
      }
      // Lockfile-only updates: nothing is installed or executed.
      if (has(cwd, "pnpm-lock.yaml")) return exec(cwd, "pnpm", ["add", spec, "--ignore-scripts", "--lockfile-only"]);
      if (has(cwd, "yarn.lock")) return exec(cwd, "yarn", ["add", spec, "--ignore-scripts"]);
      // bun.lockb is binary: what an update pulls in could not be gated.
      if (has(cwd, "bun.lockb")) return { applied: false, detail: `bun.lockb cannot be read, so the update cannot be checked: move to the text format first (bun install --save-text-lockfile)` };
      if (has(cwd, "bun.lock")) return exec(cwd, "bun", ["add", spec, "--ignore-scripts"]);
      return exec(cwd, "npm", ["install", spec, "--ignore-scripts", "--package-lock-only", "--no-audit", "--no-fund"]);
    }
    case "pypi": {
      if (has(cwd, "uv.lock")) {
        const args = ["lock", "--upgrade-package", `${c.name}==${c.version}`];
        const r = await exec(cwd, "uv", [...args, NO_BUILD]);
        return r.applied || !needsBuild(r.detail) ? r : lockInSandbox("uv", cwd, args, c, !!policy?.safeChain);
      }
      if (has(cwd, "poetry.lock")) return lockInSandbox("poetry", cwd, ["add", `${c.name}@${c.version}`, "--lock", "--no-interaction"], c, !!policy?.safeChain);
      return pinRequirements(cwd, c);
    }
    case "go": {
      const r = await exec(cwd, "go", ["get", `${c.name}@v${c.version.replace(/^v/, "")}`]);
      if (!r.applied) return r;
      const tidy = await exec(cwd, "go", ["mod", "tidy"]);
      return tidy.applied ? r : tidy;
    }
    case "cargo":
      return exec(cwd, "cargo", ["update", "-p", c.name, "--precise", c.version]);
    case "rubygems":
      return exec(cwd, "bundle", ["lock", "--update", c.name]);
    case "packagist":
      return exec(cwd, "composer", ["require", `${c.name}:${c.version}`, "--no-scripts", "--no-plugins", "--no-install"]);
    case "maven": {
      // name is group:artifact. Only direct dependencies declared in pom.xml are changed.
      if (!has(cwd, "pom.xml")) return { applied: false, detail: `no pom.xml (Gradle builds: bump ${spec} in build.gradle by hand)` };
      return exec(cwd, "mvn", ["-B", "-q", "versions:use-dep-version", `-Dincludes=${c.name}`, `-DdepVersion=${c.version}`, "-DforceVersion=true", "-DgenerateBackupPoms=false"]);
    }
    case "nuget": {
      const proj = findProject(cwd);
      if (!proj) return { applied: false, detail: `no .csproj/.fsproj found: bump ${spec} by hand` };
      // --no-restore: only the project file changes; nothing is downloaded or run.
      return exec(cwd, "dotnet", ["add", proj, "package", c.name, "--version", c.version, "--no-restore"]);
    }
    default:
      return { applied: false, detail: `automatic updates for ${String(c.ecosystem)} are not implemented yet: bump ${spec} by hand` };
  }
}

/**
 * A package that others pull in, moved forward within the ranges they ask for. Only the lockfile
 * changes. The tool picks the version, so the caller must gate it. null when the version to get rid
 * of is still there, or something older than the fix came in.
 */
async function updateTransitive(cwd: string, c: Candidate, exec: (dir: string, cmd: string, args: string[]) => Promise<ApplyResult>, cooldownDays: number): Promise<ApplyResult | null> {
  const pnpm = has(cwd, "pnpm-lock.yaml");
  if (!c.from || (!pnpm && !has(cwd, "package-lock.json"))) return null;
  const lock = path.join(cwd, pnpm ? "pnpm-lock.yaml" : "package-lock.json");
  const manifest = path.join(cwd, "package.json");
  const was = [lock, manifest].map((f) => [f, readFileSync(f, "utf8")] as const);
  const locked = () =>
    new Set(
      readLockfiles(cwd)
        .filter((p) => p.ecosystem === "npm" && p.name === c.name)
        .map((p) => p.version),
    );
  const before = locked();
  const args = pnpm
    ? ["update", c.name, "--depth", "Infinity", "--no-save", "--lockfile-only", "--ignore-scripts"]
    : ["update", c.name, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"];
  // npm takes the newest version in the range, which may be too new for the gate: first try without those.
  const old = new Date(Date.now() - cooldownDays * 86_400_000).toISOString();
  for (const more of !pnpm && cooldownDays ? [[`--before=${old}`], []] : [[]]) {
    const r = await exec(cwd, pnpm ? "pnpm" : "npm", [...args, ...more]);
    const after = locked();
    if (r.applied && !after.has(c.from) && [...after].every((v) => before.has(v) || compareVersions(v, c.version) >= 0) && readFileSync(manifest, "utf8") === was[1]![1]) return r;
    for (const [f, text] of was) {
      rmSync(f, { force: true }); // a link here would lead the write elsewhere
      writeFileSync(f, text, { flag: "wx" });
    }
  }
  return null;
}

/** The project file that references packages, at the top level. */
function findProject(cwd: string): string | null {
  return readdirSync(cwd).find((f) => /\.(cs|fs|vb)proj$/.test(f)) ?? null;
}

/** Rewrite `name==old` pins in requirements*.txt. */
function pinRequirements(cwd: string, c: Candidate): ApplyResult {
  // Not through a link: it may lead out of the project.
  const files = readdirSync(cwd).filter((f) => /^requirements.*\.txt$/.test(f) && lstatSync(path.join(cwd, f)).isFile());
  const norm = (s: string) => s.toLowerCase().replace(/[-_.]+/g, "-");
  let changed = 0;
  let hashed = false;
  const writes: Array<[string, string]> = [];
  for (const f of files) {
    const p = path.join(cwd, f);
    const lines = readFileSync(p, "utf8").split("\n");
    const next = lines.map((l) => {
      const m = /^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([^\s;#]+)(.*)$/.exec(l);
      if (m && norm(m[1]!) === norm(c.name)) {
        // The hashes belong to the old version; a new pin above them would break every install.
        if (/--hash[= ]|\\\s*$/.test(m[4] ?? "")) {
          hashed = true;
          return l;
        }
        changed++;
        return `${m[1]}${m[2] ?? ""}==${c.version}${m[4] ?? ""}`;
      }
      return l;
    });
    if (next.some((l, i) => l !== lines[i])) writes.push([p, next.join("\n")]);
  }
  if (hashed)
    return { applied: false, detail: `${c.name} is pinned with hashes: set ==${c.version} in its source file and regenerate (pip-compile --generate-hashes, or uv pip compile --generate-hashes)` };
  for (const [p, text] of writes) writeFileSync(p, text);
  return changed ? { applied: true, detail: `pinned ${c.name}==${c.version} in ${files.join(", ")}` } : { applied: false, detail: `${c.name} is not pinned in a requirements file; update it by hand` };
}
