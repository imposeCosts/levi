import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { BackendName, Config } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { toolsFor } from "../tools/registry.js";
import { strippedEnv } from "../util/exec.js";
import { ignoredPaths, isGitRepo } from "../util/gitignore.js";
import type { AgentTask } from "./backend.js";
import { lockedDown } from "./lockdown.js";
import { type RunInfo, runContext } from "./prompts.js";

/**
 * What every agent is told about its run, before the role instructions end:
 * date, platform, where it works (relative names only: absolute paths would
 * send the user's home directory to the model provider), the detected stack,
 * its turn budget and how its tools behave.
 *
 * Values read from the repository (branch, runtime versions, test command)
 * are untrusted, so they are cut to a short, plain character set before they
 * go into the system prompt: no newlines, quotes or tags.
 */

/** Backends whose own read/search tools stay on: levi serves them only the tools they lack. */
const OWN_TOOLS: BackendName[] = ["cursor"];
/** Backends that keep their own tools without the lockdown. Grok and Antigravity are always locked down; the others have none. */
export const UNLOCKS: BackendName[] = ["claude-code", "codex", "opencode", "cursor"];

export function safe(s: string, max = 40): string {
  return s
    .replace(/\s+/g, " ")
    .replace(/[^A-Za-z0-9 ._+:@/^~<>=*|,(){}-]/g, "")
    .trim()
    .slice(0, max);
}

export function localDate(now = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}`;
}

export function platformName(platform: string = process.platform, arch: string = process.arch): string {
  const os = platform === "darwin" ? "macOS" : platform === "linux" ? "Linux" : platform === "win32" ? "Windows" : platform;
  return `${os} (${arch})`;
}

function git(cwd: string, args: string[]): string | undefined {
  const r = spawnSync("git", args, { cwd, env: strippedEnv(), encoding: "utf8", timeout: 10_000 });
  return r.status === 0 ? r.stdout.trim() || undefined : undefined;
}

export function gitPosition(root: string, stateRoot: string): RunInfo["git"] {
  if (!isGitRepo(root)) return undefined;
  const branch = git(root, ["symbolic-ref", "--short", "-q", "HEAD"]);
  const base = git(root, ["rev-parse", "--short", "HEAD"]);
  return {
    branch: branch ? safe(branch, 80) : undefined,
    base: base && /^[0-9a-f]{4,40}$/.test(base) ? base : undefined,
    worktree: path.resolve(root) !== path.resolve(stateRoot),
  };
}

const RUNTIME_FILES = ["package.json", ".nvmrc", ".node-version", "go.mod", "pyproject.toml", ".python-version", "Cargo.toml"];

/** Runtime versions the project declares, from top-level manifests that git does not ignore. */
export function declaredRuntimes(root: string): string[] {
  const present = RUNTIME_FILES.filter((f) => existsSync(path.join(root, f)));
  let ignored = new Set<string>();
  try {
    ignored = ignoredPaths(root, present);
  } catch {
    return [];
  }
  const read = (f: string) => (present.includes(f) && !ignored.has(f) ? readFileSync(path.join(root, f), "utf8").slice(0, 64_000) : undefined);
  const out: string[] = [];
  const add = (name: string, v: string | undefined) => {
    const s = v ? safe(v, 30) : "";
    if (s && !out.some((x) => x.startsWith(`${name} `))) out.push(`${name} ${s}`);
  };
  try {
    const pkg = read("package.json");
    if (pkg) add("Node", (JSON.parse(pkg) as { engines?: { node?: unknown } }).engines?.node as string | undefined);
  } catch {
    /* not JSON */
  }
  add("Node", read(".nvmrc")?.split("\n")[0]);
  add("Node", read(".node-version")?.split("\n")[0]);
  add("Go", /^go\s+(\S+)/m.exec(read("go.mod") ?? "")?.[1]);
  add("Python", /^requires-python\s*=\s*["']([^"']+)["']/m.exec(read("pyproject.toml") ?? "")?.[1]);
  add("Python", read(".python-version")?.split("\n")[0]);
  add("Rust", /^rust-version\s*=\s*["']([^"']+)["']/m.exec(read("Cargo.toml") ?? "")?.[1]);
  return out;
}

export function turnBudget(cfg: Config, backend: BackendName): number | undefined {
  const b = cfg.backends;
  switch (backend) {
    case "claude-code":
      return b.claudeCode.maxTurns;
    case "opencode":
      return b.opencode.maxSteps;
    case "anthropic-api":
      return b.anthropic.maxIterations;
    case "ollama":
      return b.ollama.maxIterations;
    default:
      return undefined;
  }
}

export function gatherRunInfo(task: Pick<AgentTask, "role" | "ctx" | "stateRoot">, backend: BackendName, now = new Date()): RunInfo {
  const { role, ctx } = task;
  let project: ReturnType<ProjectState["project"]> | null = null;
  try {
    const st = new ProjectState(task.stateRoot);
    if (st.exists()) project = st.project();
  } catch {
    project = null;
  }
  const test = ctx.cfg.fix.regressionTests.fileCommand ?? ctx.cfg.fix.testCommand;
  const tools = toolsFor(role, { excludeBuiltinEquivalents: OWN_TOOLS.includes(backend), cfg: ctx.cfg }).map((t) => t.name);
  return {
    role,
    date: localDate(now),
    platform: platformName(),
    project: safe(path.basename(path.resolve(task.stateRoot)), 80) || "project",
    // The blind reviewer gets the diff and nothing it does not need; malware and tooling look at something other than the project.
    stack:
      role === "review" || role === "malware" || role === "tooling"
        ? undefined
        : {
            languages: (project?.languages ?? []).map((x) => safe(x)),
            frameworks: (project?.frameworks ?? []).map((x) => safe(x)),
            packageManagers: (project?.packageManagers ?? []).map((x) => safe(x)),
            runtimes: declaredRuntimes(ctx.root),
            testCommand: (role === "fix" || role === "test" || role === "attack") && test?.length ? safe(test.join(" "), 100) : undefined,
          },
    git: gitPosition(ctx.root, task.stateRoot),
    maxTurns: turnBudget(ctx.cfg, backend),
    tools,
    ownTools: UNLOCKS.includes(backend) && !lockedDown(task),
  };
}

/** The role instructions plus the run context. */
export function withRunContext(task: Pick<AgentTask, "role" | "ctx" | "stateRoot" | "system">, backend: BackendName, now = new Date()): string {
  try {
    return `${task.system}\n\n${runContext(gatherRunInfo(task, backend, now))}`;
  } catch {
    // Context is a help, never a reason for an agent run to fail.
    return task.system;
  }
}
