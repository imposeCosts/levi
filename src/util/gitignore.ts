import { spawnSync } from "node:child_process";
import { constants, copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync } from "node:fs";
import path from "node:path";
import { strippedEnv } from "./exec.js";

/**
 * .gitignore is a boundary for everything levi shows an AI agent: ignored
 * files (.env, local credentials, build output, other people's checkouts) are
 * never listed, read, searched, written or reported. git's own rules are the
 * source of truth (nested .gitignore files, .git/info/exclude, the global
 * excludes file). Tracked files count as part of the repo even when they match
 * a pattern, exactly as git treats them.
 *
 * A folder that is no repository but holds some (~/projects) follows the rules of
 * each repository inside it. With no repository at all there are no ignore rules
 * to honour; callers fall back to skipping well-known dependency/build directories.
 */

function git(root: string, args: string[], input?: string): { status: number; stdout: string; stderr: string } {
  const r = spawnSync("git", args, { cwd: root, input, env: strippedEnv(), maxBuffer: 256 * 1024 * 1024, timeout: 120_000, encoding: "utf8" });
  return { status: r.status ?? 128, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

const repoCache = new Map<string, boolean>();

export function isGitRepo(root: string): boolean {
  const key = path.resolve(root);
  let v = repoCache.get(key);
  if (v === undefined) {
    v = git(key, ["rev-parse", "--is-inside-work-tree"]).stdout.trim() === "true";
    repoCache.set(key, v);
  }
  return v;
}

/** Paths under .git/ are never shown: they hold remotes (sometimes with tokens), hooks and history. */
export function isGitInternal(rel: string): boolean {
  return rel.split("/").includes(".git");
}

function submodules(root: string): string[] {
  const r = git(root, ["ls-files", "--stage", "-z"]);
  if (r.status !== 0) throw new Error(`git ls-files failed: ${r.stderr.trim()}`);
  return r.stdout
    .split("\0")
    .filter((e) => e.startsWith("160000 "))
    .map((e) => e.slice(e.indexOf("\t") + 1));
}

/** The outermost directory on the way to `rel` that is a repository of its own, if any. */
function nestedRepo(root: string, rel: string, seen: Map<string, boolean>): string | undefined {
  const parts = rel.split("/");
  for (let i = 1; i < parts.length; i++) {
    const dir = parts.slice(0, i).join("/");
    let is = seen.get(dir);
    if (is === undefined) seen.set(dir, (is = existsSync(path.join(root, dir, ".git")) && isGitRepo(path.join(root, dir))));
    if (is) return dir;
  }
  return undefined;
}

/** The first symlinked directory on the way to `rel`, if any. */
function symlinkedParent(root: string, rel: string): string | undefined {
  const parts = rel.split("/");
  for (let i = 1; i < parts.length; i++) {
    const parent = parts.slice(0, i).join("/");
    try {
      if (lstatSync(path.join(root, parent)).isSymbolicLink()) return parent;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * The subset of `paths` (relative to root) that git ignores. Not cached:
 * agents and scanners create files during a run.
 */
export function ignoredPaths(root: string, paths: string[]): Set<string> {
  const out = new Set<string>();
  if (paths.length === 0) return out;
  const inRepo = isGitRepo(root);
  // check-ignore fails on paths inside a submodule or beyond a symlink: handle both first.
  const modules = inRepo ? submodules(root) : [];
  const seen = new Map<string, boolean>();
  const inModule = new Map<string, string[]>();
  const own: string[] = [];
  for (const p of paths) {
    const module = modules.find((m) => p.startsWith(`${m}/`));
    const nested = module ?? nestedRepo(root, p, seen);
    if (nested) inModule.set(nested, [...(inModule.get(nested) ?? []), p]);
    // A nested repository that is no submodule can also be ignored as a whole by this one: ask both.
    if (module || !inRepo) continue;
    // What lies behind a symlink is not part of the repository.
    if (symlinkedParent(root, p)) out.add(p);
    else own.push(p);
  }
  for (const [module, inside] of inModule) {
    const dir = path.join(root, module);
    // Not checked out: there is no repository to ask.
    if (!existsSync(path.join(dir, ".git"))) {
      for (const p of inside) out.add(p);
      continue;
    }
    // The submodule's own ignore rules apply to its files.
    for (const p of ignoredPaths(
      dir,
      inside.map((f) => f.slice(module.length + 1)),
    ))
      out.add(`${module}/${p}`);
  }
  if (own.length === 0) return out;
  // check-ignore exits 1 when nothing is ignored, 0 when something is, 128 on error.
  const r = git(root, ["check-ignore", "--stdin", "-z"], own.join("\0") + "\0");
  if (r.status === 128) throw new Error(`git check-ignore failed; refusing to guess what is ignored: ${r.stderr.trim().slice(0, 300)}`);
  for (const p of r.stdout.split("\0")) if (p) out.add(p);
  return out;
}

export function isIgnored(root: string, rel: string): boolean {
  if (isGitInternal(rel)) return true;
  return ignoredPaths(root, [rel]).has(rel);
}

/** Throw if an agent may not see or touch this path. */
export function assertVisible(root: string, rel: string): void {
  if (isGitInternal(rel)) throw new Error(`${rel} is inside .git; agents cannot access it`);
  if (isIgnored(root, rel)) throw new Error(`${rel} is excluded by .gitignore; levi does not show ignored files to agents`);
}

/** Directories that tools fill with other people's code or caches. Not vendor/ or build/: those can hold your own code. */
export const DEPENDENCY_DIRS: ReadonlySet<string> = new Set(["node_modules", "bower_components", ".venv", "venv", "__pycache__", ".tox", ".terraform", ".next"]);

/** The outermost dependency directory on the way to `rel` ("apps/web/node_modules"), if any. */
function dependencyDirOf(rel: string): string | undefined {
  const parts = rel.split("/");
  const i = parts.slice(0, -1).findIndex((p) => DEPENDENCY_DIRS.has(p));
  return i < 0 ? undefined : parts.slice(0, i + 1).join("/");
}

function listFiles(root: string, kind: "--cached" | "--others"): string[] {
  const r = git(root, ["ls-files", kind, ...(kind === "--others" ? ["--exclude-standard"] : []), "-z"]);
  if (r.status !== 0) throw new Error(`git ls-files failed: ${r.stderr.trim()}`);
  return r.stdout.split("\0").filter(Boolean);
}

/**
 * Dependency directories, at any depth, with files that git neither tracks nor ignores: someone
 * forgot them in .gitignore. levi treats those files as ignored. Committed ones stay part of the repo.
 */
export function unignoredDependencyDirs(root: string): string[] {
  if (!isGitRepo(root)) return [];
  return [
    ...new Set(
      listFiles(root, "--others")
        .map(dependencyDirOf)
        .filter((d): d is string => !!d),
    ),
  ].sort();
}

/** The subset of `paths` that are untracked files in a dependency directory. */
export function untrackedDependencies(root: string, paths: string[]): Set<string> {
  const inside = paths.filter((p) => dependencyDirOf(p));
  if (inside.length === 0 || !isGitRepo(root)) return new Set();
  const tracked = new Set(listFiles(root, "--cached"));
  const modules = submodules(root);
  return new Set(inside.filter((p) => !tracked.has(p) && !modules.some((m) => p.startsWith(`${m}/`))));
}

/**
 * Every file an agent may see: tracked files plus untracked files that are not
 * ignored or in a dependency directory. In a folder that holds repositories, the
 * same for each of them, plus the loose files. null when there is no repository.
 */
export function visibleFiles(root: string): string[] | null {
  if (!isGitRepo(root)) {
    if (!existsSync(root)) return null;
    const all = walkPlain(root);
    const repos = new Set(all.filter((f) => isNestedRepo(root, f)));
    if (repos.size === 0) return null;
    return all.flatMap((f) => (repos.has(f) ? (visibleFiles(path.join(root, f)) ?? []).map((x) => `${f}/${x}`) : lstatSync(path.join(root, f)).isFile() ? [f] : []));
  }
  const seen = new Set<string>();
  for (const p of [...listFiles(root, "--cached"), ...listFiles(root, "--others").filter((f) => !dependencyDirOf(f))]) {
    // ls-files still lists tracked files deleted from the working tree
    if (!seen.has(p) && existsSync(path.join(root, p))) seen.add(p);
  }
  return [...seen];
}

/**
 * Copy the visible files of `root` into `dest`, for agents whose own tools we
 * cannot restrict (Codex's shell). Symlinks are skipped (they could point
 * outside the repo), and so are files over `maxBytes`.
 */
export function materializeVisible(root: string, dest: string, maxBytes = 5 * 1024 * 1024): { files: number; skipped: number } {
  const files = visibleFiles(root);
  if (!files) throw new Error(`${root} is not a git repository`);
  let copied = 0;
  let skipped = 0;
  for (const rel of files) {
    if (isGitInternal(rel)) continue;
    const src = path.join(root, rel);
    const st = lstatSync(src);
    if (!st.isFile() || st.size > maxBytes) {
      skipped++;
      continue;
    }
    const to = path.join(dest, rel);
    mkdirSync(path.dirname(to), { recursive: true });
    copyFileSync(src, to);
    copied++;
  }
  return { files: copied, skipped };
}

/** What git ignores under `root`, as absolute paths; a directory that is ignored as a whole is one entry. */
export function ignoredEntries(root: string): string[] {
  if (!isGitRepo(root)) return [];
  const r = git(root, ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"]);
  if (r.status !== 0) throw new Error(`git ls-files failed; refusing to guess what is ignored: ${r.stderr.trim().slice(0, 300)}`);
  return r.stdout.split("\0").flatMap((p) => (p ? [path.join(root, p)] : []));
}

const isNestedRepo = (root: string, rel: string) => existsSync(path.join(root, rel, ".git")) && isGitRepo(path.join(root, rel));

/** Whether .gitignore rules apply anywhere here: a repository, or a folder that holds some. */
export function hasIgnoreRules(root: string): boolean {
  return isGitRepo(root) || nestedRepos(root).length > 0;
}

/** The repositories inside a folder that is none itself. */
export function nestedRepos(root: string): string[] {
  return isGitRepo(root)
    ? []
    : walkPlain(root)
        .filter((f) => isNestedRepo(root, f))
        .sort();
}

/** Outside a git repository: all files except dependency directories. A repository further down is one entry. */
export function walkPlain(root: string, dir = "", out: string[] = []): string[] {
  let entries;
  try {
    entries = readdirSync(path.join(root, dir), { withFileTypes: true });
  } catch (e) {
    // A folder we may not read further down is no reason to stop; the root is.
    if (dir) return out;
    throw e;
  }
  for (const e of entries) {
    const rel = dir ? `${dir}/${e.name}` : e.name;
    if (!e.isDirectory()) out.push(rel);
    else if (DEPENDENCY_DIRS.has(e.name) || e.name === ".git" || e.name === ".levi") continue;
    else if (isNestedRepo(root, rel)) out.push(rel);
    else walkPlain(root, rel, out);
  }
  return out;
}

/**
 * Like materializeVisible, but with the files of submodules and nested repositories (each with its
 * own ignore rules), no size limit, and also for a folder that is no repository.
 */
export function copyVisibleTree(root: string, dest: string): void {
  for (const rel of visibleFiles(root) ?? walkPlain(root)) {
    if (isGitInternal(rel)) continue;
    const src = path.join(root, rel);
    const to = path.join(dest, rel);
    const st = lstatSync(src);
    if (st.isDirectory()) {
      // Without its own .git, git would answer for the parent repository again.
      if (existsSync(path.join(src, ".git"))) copyVisibleTree(src, to);
    } else if (st.isFile()) {
      mkdirSync(path.dirname(to), { recursive: true });
      copyFileSync(src, to, constants.COPYFILE_FICLONE);
    }
  }
}
