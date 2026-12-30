import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { run } from "../util/exec.js";
import { locked } from "../util/pool.js";
import { VERSION } from "../util/version.js";

async function git(cwd: string, args: string[], allowFail = false): Promise<string> {
  const r = await run("git", args, { cwd, timeoutMs: 120_000 });
  if (r.exitCode !== 0 && !allowFail) throw new Error(`git ${args.join(" ")} failed: ${r.stderr || r.stdout}`);
  return r.stdout;
}

export async function isGitRepo(root: string): Promise<boolean> {
  const r = await run("git", ["rev-parse", "--is-inside-work-tree"], { cwd: root, timeoutMs: 10_000 });
  return r.exitCode === 0 && r.stdout.trim() === "true";
}

export async function headCommit(root: string): Promise<string | undefined> {
  const r = await run("git", ["rev-parse", "--short", "HEAD"], { cwd: root, timeoutMs: 10_000 });
  return r.exitCode === 0 ? r.stdout.trim() : undefined;
}

export async function isDirty(root: string): Promise<boolean> {
  return (await git(root, ["status", "--porcelain", "--untracked-files=no"])).trim().length > 0;
}

export function runStamp(d = new Date()): string {
  return d.toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "-");
}

export interface Worktree {
  path: string;
  branch: string;
  base: string;
}

/**
 * Every fix/update run works in its own worktree on a new branch, so the
 * user's checkout is never touched and a failed run is thrown away whole.
 */
export async function createWorktree(root: string, workDir: string, branch: string, worktreeDir?: string, from = "HEAD"): Promise<Worktree> {
  if (!(await isGitRepo(root))) throw new Error(`${root} is not a git repository`);
  const base = (await git(root, ["rev-parse", "--verify", "--end-of-options", `${from}^{commit}`])).trim();
  const parent = worktreeDir ? path.resolve(root, worktreeDir) : path.join(workDir, "worktrees");
  const dir = path.join(parent, branch.replace(/[^\w.-]+/g, "_"));
  mkdirSync(path.dirname(dir), { recursive: true });
  // git keeps its list of worktrees and branches in shared files: one change at a time.
  await locked(root, async () => {
    if (existsSync(dir)) await git(root, ["worktree", "remove", "--force", dir], true);
    await git(root, ["worktree", "add", "-b", branch, dir, base]);
  });
  return { path: dir, branch, base };
}

/** The files of one commit in a directory of their own, on no branch. */
export async function detachedWorktree(root: string, workDir: string, commit: string): Promise<Worktree> {
  const dir = path.join(workDir, "worktrees", `at-${commit.slice(0, 12)}-${process.pid}`);
  mkdirSync(path.dirname(dir), { recursive: true });
  await locked(root, () => git(root, ["worktree", "add", "--detach", dir, commit]));
  return { path: dir, branch: "", base: commit };
}

export async function removeWorktree(root: string, wt: Worktree, deleteBranch: boolean): Promise<void> {
  await locked(root, async () => {
    await git(root, ["worktree", "remove", "--force", wt.path], true);
    if (deleteBranch) await git(root, ["branch", "-D", wt.branch], true);
  });
}

/** Back to `commit`, for building the branch again. */
export async function resetTo(cwd: string, commit: string): Promise<void> {
  await git(cwd, ["reset", "--hard", "-q", commit]);
  await git(cwd, ["clean", "-fdq", "-e", ".levi/"]);
}

/** The files as they are now, committed or not. */
export async function snapshot(cwd: string): Promise<string> {
  await git(cwd, ["add", "-A"]);
  const tree = (await git(cwd, ["write-tree"])).trim();
  await git(cwd, ["reset", "-q"]);
  return tree;
}
/** Put the files of a snapshot back. What git ignores stays. */
export async function restore(cwd: string, tree: string): Promise<void> {
  await git(cwd, ["read-tree", "--reset", "-u", tree]);
  await git(cwd, ["clean", "-fdq", "-e", ".levi/"]);
  await git(cwd, ["reset", "-q"]);
}

/** Copy commits from another branch. False, with nothing changed, when they do not fit. */
export async function cherryPick(cwd: string, commits: string[]): Promise<boolean> {
  const start = (await git(cwd, ["rev-parse", "HEAD"])).trim();
  const r = await run("git", ["-c", "user.name=levi", "-c", "user.email=levi@localhost", "-c", "commit.gpgsign=false", "cherry-pick", ...commits], { cwd, timeoutMs: 120_000 });
  if (r.exitCode === 0) return true;
  await git(cwd, ["cherry-pick", "--abort"], true);
  await resetTo(cwd, start);
  return false;
}

/** Diff of uncommitted changes (tracked + new files) in the worktree. */
export async function workingDiff(cwd: string): Promise<string> {
  await git(cwd, ["add", "-A", "--intent-to-add", "."], true);
  return git(cwd, ["diff", "--no-color", "--no-ext-diff"]);
}

export async function changedFiles(cwd: string): Promise<string[]> {
  await git(cwd, ["add", "-A", "--intent-to-add", "."], true);
  const out = await git(cwd, ["diff", "--name-only"]);
  return out
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Throw away uncommitted changes (a rejected attempt). */
export async function discardChanges(cwd: string): Promise<void> {
  await git(cwd, ["reset", "--hard", "-q"]);
  await git(cwd, ["clean", "-fdq", "-e", ".levi/"]);
}

/** Who did the work: agent backends that really ran, not the ones asked first. */
export interface MadeBy {
  agent?: string;
  reviewer?: string;
}

/** `by`: null leaves the closing lines out (output.commitDetails: false). */
export async function commitAll(cwd: string, message: string, by: MadeBy | null): Promise<string> {
  const made = !by ? [] : [`levi-version: ${VERSION}`, ...(by.agent ? [`levi-agent: ${by.agent}`] : []), ...(by.reviewer ? [`levi-reviewer: ${by.reviewer}`] : [])];
  await git(cwd, ["add", "-A"]);
  await git(cwd, ["-c", "user.name=levi", "-c", "user.email=levi@localhost", "commit", "-q", "--no-verify", "-m", `${message.trimEnd()}\n\n${made.join("\n")}`.trimEnd()]);
  return (await git(cwd, ["rev-parse", "--short", "HEAD"])).trim();
}

export async function commitCount(cwd: string, base: string): Promise<number> {
  return Number((await git(cwd, ["rev-list", "--count", `${base}..HEAD`])).trim() || "0");
}

export const headOf = async (cwd: string): Promise<string> => (await git(cwd, ["rev-parse", "HEAD"])).trim();
/** Commits after `base`, oldest first. */
export const commitsSince = async (cwd: string, base: string): Promise<string[]> => (await git(cwd, ["rev-list", "--reverse", `${base}..HEAD`])).split("\n").filter(Boolean);
export const diffSince = (cwd: string, base: string): Promise<string> => git(cwd, ["diff", "--no-color", "--no-ext-diff", `${base}..HEAD`]);

/** Write each commit since base as a .patch file into outDir. */
export async function exportPatches(cwd: string, base: string, outDir: string): Promise<string[]> {
  mkdirSync(outDir, { recursive: true });
  const out = await git(cwd, ["format-patch", "-o", outDir, `${base}..HEAD`]);
  return out
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}
