import { existsSync, mkdirSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { run } from "../util/exec.js";

/**
 * Repositories levi cloned itself, for work on a repository that is not checked out here. They are
 * a cache: every run resets the files to the remote's default branch. Code in them was never
 * chosen by you to run on this computer, so tests and installs there only run in a sandbox.
 */
const cacheHome = () => (process.env.XDG_CACHE_HOME && path.isAbsolute(process.env.XDG_CACHE_HOME) ? process.env.XDG_CACHE_HOME : path.join(os.homedir(), ".cache"));
export const clonesDir = () => path.join(cacheHome(), "levi", "repos");

/** Reports and logs of runs over repositories that are not checked out here. Only you can read it. */
export function fleetHome(): string {
  const data = process.env.XDG_DATA_HOME && path.isAbsolute(process.env.XDG_DATA_HOME) ? process.env.XDG_DATA_HOME : path.join(os.homedir(), ".local", "share");
  const dir = path.join(data, "levi", "dependabot");
  mkdirSync(path.join(dir, ".levi"), { recursive: true, mode: 0o700 });
  return dir;
}
/** Whether a run is only about the project in `root`, set up with `levi init`. */
export const ownRepoOnly = (o: { org?: string; repo?: string[] }, root: string): boolean => !o.org && !o.repo?.length && existsSync(path.join(root, ".levi", "config.yaml"));

const real = (p: string) => {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
};
export function inClone(dir: string): boolean {
  const rel = path.relative(real(clonesDir()), real(dir));
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

export const REPO = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[\w.-]{1,100}$/;
export const NET = { keepEnv: ["GH_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK"], env: { GIT_TERMINAL_PROMPT: "0", GIT_LFS_SKIP_SMUDGE: "1" } };
const HELPER = "credential.https://github.com.helper";

export async function git(cwd: string, args: string[], net = false): Promise<string> {
  const r = await run("git", args, { cwd, timeoutMs: net ? 10 * 60_000 : 120_000, ...(net ? NET : {}) });
  if (r.exitCode !== 0) throw new Error(`git ${args.find((a) => /^[a-z]/.test(a) && !a.includes("=")) ?? ""} failed: ${(r.stderr || r.stdout).trim().split("\n").at(-1)?.slice(0, 300)}`);
  return r.stdout.trim();
}

/** For the whole run: git must not take a directory for a repository just because it looks like one. */
export function hardenGit(): void {
  const n = Number(process.env.GIT_CONFIG_COUNT) || 0;
  Object.assign(process.env, { GIT_CONFIG_COUNT: String(n + 1), [`GIT_CONFIG_KEY_${n}`]: "safe.bareRepository", [`GIT_CONFIG_VALUE_${n}`]: "explicit" });
}

/** The clone of a repository on github.com, at the newest commit of its default branch. */
export async function freshClone(repo: string, branch: string): Promise<{ root: string; base: string }> {
  if (!REPO.test(repo)) throw new Error(`"${repo}" is not owner/name`);
  const root = path.join(clonesDir(), ...repo.toLowerCase().split("/"));
  if (!existsSync(path.join(root, ".git"))) {
    mkdirSync(path.dirname(root), { recursive: true, mode: 0o700 });
    // Your gh login answers for git, whatever git itself is set up with.
    await git(
      path.dirname(root),
      ["-c", `${HELPER}=`, "-c", `${HELPER}=!gh auth git-credential`, "clone", "--quiet", "--no-tags", "--single-branch", "--branch", branch, "--", `https://github.com/${repo}.git`, root],
      true,
    );
    await git(root, ["config", "--add", HELPER, ""]);
    await git(root, ["config", "--add", HELPER, "!gh auth git-credential"]);
  }
  const base = await fetchBranch(root, branch);
  await git(root, ["checkout", "--quiet", "--force", "--detach", base]);
  await git(root, ["clean", "-fdq", "-e", ".levi/.work/"]);
  await git(root, ["worktree", "prune"]);
  return { root, base };
}

/** The newest commit of the remote's branch. Changes no files and no local branch. */
export async function fetchBranch(root: string, branch: string): Promise<string> {
  await git(root, ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "origin", `+refs/heads/${branch}:refs/remotes/origin/${branch}`], true);
  return git(root, ["rev-parse", "--verify", "--end-of-options", `refs/remotes/origin/${branch}^{commit}`]);
}
