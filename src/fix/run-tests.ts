import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { inProject } from "../agents/project-box.js";
import { sandboxUnavailable } from "../agents/sandbox.js";
import type { Config } from "../config/schema.js";
import { isTrusted } from "../config/user.js";
import { needsBuild } from "../deps/build-lock.js";
import { detectStack } from "../detect/stack.js";
import { inClone } from "../git/clones.js";
import { restore, snapshot } from "../git/worktree.js";
import type { RunResult } from "../util/exec.js";
import { isIgnored } from "../util/gitignore.js";
import { asTest } from "../util/pool.js";

/** Runs a project's test suite, and first installs what it needs. */
export interface Suite {
  /** null: not run, see `why`. */
  ok: boolean | null;
  tail: string;
  /** "exit code 1", "exit code -1 (timed out)". */
  exit?: string;
  why?: string;
}

const MINUTES = 60_000;

/** The test command of a repository levi cloned: what its config or its files say, once you have approved it. */
export function cloneTestCommand(root: string, cfg: Config): string[] | undefined {
  if (!inClone(root)) return cfg.fix.testCommand;
  const cmd = cfg.fix.testCommand ?? detectStack(root).testCommand;
  return cmd?.length && isTrusted(root, "fix.testCommand", cmd) ? cmd : undefined;
}

/** Installs what the lockfile in `dir` names, without install scripts. Returns why it could not. */
export async function install(root: string, dir: string): Promise<string | null> {
  const at = path.join(root, dir);
  const has = (f: string) => existsSync(path.join(at, f));
  let argv: string[] | null = null;
  let env: Record<string, string> = {};
  if (has("package-lock.json")) argv = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"];
  else if (has("pnpm-lock.yaml")) argv = ["pnpm", "install", "--frozen-lockfile", "--ignore-scripts"];
  else if (has("yarn.lock")) {
    const modern = /^__metadata:/m.test(readFileSync(path.join(at, "yarn.lock"), "utf8"));
    argv = modern ? ["yarn", "install", "--immutable"] : ["yarn", "install", "--frozen-lockfile", "--ignore-scripts"];
    env = { YARN_ENABLE_SCRIPTS: "false" };
  }
  const failed = (r: RunResult, what: string) => `${what} failed: ${(r.stderr || r.stdout).trim().slice(-300)}`;
  if (argv) {
    // levi commits everything git does not ignore: installed packages must not get in there.
    if (!isIgnored(root, path.posix.join(dir, "node_modules/x"))) return `node_modules is not in .gitignore${dir === "." ? "" : ` (${dir})`}, so levi does not install there`;
    const r = await inProject(at, argv, { env, timeoutMs: 15 * MINUTES });
    return r.exitCode === 0 ? null : failed(r, argv.slice(0, 2).join(" "));
  }
  if (has("uv.lock")) {
    // Some packages have to be built, and building runs their code: in a sandbox, or not at all.
    const box = !(await sandboxUnavailable());
    const r = await inProject(at, ["uv", "sync", "--frozen", ...(box ? [] : ["--no-build"])], { box, env: { UV_LINK_MODE: "copy" }, timeoutMs: 15 * MINUTES });
    if (r.exitCode === 0) return null;
    return needsBuild(r.stderr) ? "uv sync has to build packages, which levi only does in a sandbox" : failed(r, "uv sync");
  }
  return null;
}

const isWorktree = (cwd: string) => existsSync(path.join(cwd, ".git")) && !existsSync(path.join(cwd, ".git", "HEAD"));

/**
 * `installIn`: directories whose lockfile is installed first; left out, the suite runs on what is there.
 * In a worktree of levi, files the tests write or change are put back, so they never end up in a commit.
 */
export function runSuite(cwd: string, cfg: Config, installIn?: string[]): Promise<Suite> {
  const cmd = cfg.fix.testCommand;
  if (!cmd?.length) return Promise.resolve({ ok: null, tail: "", why: "no test command" });
  return asTest(async () => {
    const tree = isWorktree(cwd) ? await snapshot(cwd) : null;
    try {
      for (const dir of new Set(installIn ?? [])) {
        const why = await install(cwd, dir);
        if (why) return { ok: null, tail: "", why };
      }
      const r = await inProject(cwd, cmd, { timeoutMs: 20 * MINUTES });
      return { ok: r.exitCode === 0, tail: `${r.stdout}\n${r.stderr}`.trim().slice(-6000), exit: `exit code ${r.exitCode}${r.timedOut ? " (timed out)" : ""}` };
    } catch (e) {
      return { ok: null, tail: "", why: (e as Error).message };
    } finally {
      if (tree) await restore(cwd, tree);
    }
  });
}
