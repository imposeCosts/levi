import { closeSync, constants, existsSync, lstatSync, openSync, realpathSync, writeSync } from "node:fs";
import path from "node:path";

/**
 * Resolve a model- or scanner-supplied path inside `root`. Throws if it
 * escapes the root, including through symlinks.
 */
export function confine(root: string, p: string): string {
  const absRoot = realpathSync(path.resolve(root));
  const candidate = path.resolve(absRoot, p);
  // Resolve symlinks for the deepest part of the path that exists.
  let probe = candidate;
  while (!existsSync(probe) && probe !== path.dirname(probe)) {
    probe = path.dirname(probe);
  }
  const real = path.join(realpathSync(probe), path.relative(probe, candidate));
  if (outside(path.relative(absRoot, real))) {
    throw new Error(`path escapes the project root: ${p}`);
  }
  return real;
}

/** A root-relative path that leaves the root ("..", "../x" or absolute); "..foo" stays inside. */
function outside(rel: string): boolean {
  return rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
}

/**
 * Resolve a path levi is about to write inside `root`, refusing any symlink
 * on the way. confine() follows links, which is right for reads but not for
 * writes: a committed link to a file that does not exist yet passes the
 * containment check, and the write then lands wherever the link points.
 */
export function confineWrite(root: string, p: string): string {
  const absRoot = realpathSync(path.resolve(root));
  const candidate = path.resolve(absRoot, p);
  const rel = path.relative(absRoot, candidate);
  if (rel === "" || outside(rel)) throw new Error(`path escapes the project root: ${p}`);
  let cur = absRoot;
  for (const part of rel.split(path.sep)) {
    cur = path.join(cur, part);
    let isLink: boolean;
    try {
      isLink = lstatSync(cur).isSymbolicLink();
    } catch {
      break; // nothing exists from here down, so there is no link to follow
    }
    if (isLink) throw new Error(`refusing to write through a symlink: ${path.relative(absRoot, cur).split(path.sep).join("/")}`);
  }
  return candidate;
}

/**
 * Write a file without following a symlink at the final component, even one
 * swapped in after confineWrite() checked it. `create` also refuses an existing file.
 */
export function writeFileNoFollow(abs: string, data: string | Uint8Array, opts: { create?: boolean } = {}): void {
  const flags = constants.O_WRONLY | constants.O_CREAT | (opts.create ? constants.O_EXCL : constants.O_TRUNC) | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(abs, flags, 0o644);
  try {
    const buf = typeof data === "string" ? Buffer.from(data) : data;
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
  } finally {
    closeSync(fd);
  }
}

/** Path relative to root with forward slashes; strips file:// and leading ./ */
export function relPath(root: string, p: string): string {
  let s = p.replace(/^file:\/\//, "");
  if (path.isAbsolute(s)) s = path.relative(root, s);
  return s.split(path.sep).join("/").replace(/^\.\//, "");
}

export const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  "target",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  ".levi",
  "coverage",
]);
