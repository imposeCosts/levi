import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { visibleFiles } from "../util/gitignore.js";

/**
 * Indexes of a project's code, kept in levi's cache directory and never in the project. An index is
 * made from a copy of the files that agents may see, and named after their content: it is never out
 * of date, and a worktree of the same commit uses the same one.
 */

/** Files that say how modules find each other. Settings of the index programs themselves are left out: a project could hide code with them. */
const MODULES = /(^|\/)(package\.json|tsconfig[^/]*\.json|jsconfig\.json|go\.mod|Cargo\.toml|composer\.json|pyproject\.toml)$/;
const MAX_FILES = 50_000;
const MAX_BYTES = 4 * 1024 * 1024;
const KEEP = 10;
const DAY = 86_400_000;

export const indexHome = () => path.join(process.env.XDG_CACHE_HOME && path.isAbsolute(process.env.XDG_CACHE_HOME) ? process.env.XDG_CACHE_HOME : path.join(os.homedir(), ".cache"), "levi", "index");

// Hashing every file for every question would be slow: once per state of the file.
const hashes = new Map<string, { stamp: string; hash: string }>();
function hashOf(abs: string, stamp: string): string {
  const known = hashes.get(abs);
  if (known?.stamp === stamp) return known.hash;
  const hash = createHash("sha256").update(readFileSync(abs)).digest("hex");
  hashes.set(abs, { stamp, hash });
  return hash;
}

function sources(root: string, code: RegExp): Array<{ file: string; hash: string }> {
  const out: Array<{ file: string; hash: string }> = [];
  for (const file of (visibleFiles(root) ?? []).sort()) {
    if (!code.test(file) && !MODULES.test(file)) continue;
    const abs = path.join(root, file);
    const st = lstatSync(abs, { throwIfNoEntry: false });
    if (!st?.isFile() || st.size > MAX_BYTES) continue; // links could lead out of the project
    out.push({ file, hash: hashOf(abs, `${st.size}:${st.mtimeMs}:${st.ctimeMs}`) });
  }
  return out;
}

function prune(home: string): void {
  const dirs = readdirSync(home)
    .map((d) => ({ d: path.join(home, d), t: statSync(path.join(home, d), { throwIfNoEntry: false })?.mtimeMs ?? 0 }))
    .sort((a, b) => b.t - a.t);
  // Not one of the last day: another run may be using it.
  dirs.forEach(({ d, t }, i) => {
    if (Date.now() - t > (i < KEEP ? 30 * DAY : DAY)) rmSync(d, { recursive: true, force: true });
  });
}

const building = new Map<string, Promise<string>>();

/** The directory of the index, made now if there is none for this code. `build` gets a directory with the sources in src/. */
export async function indexFor(root: string, kind: string, code: RegExp, build: (dir: string) => Promise<void>): Promise<string> {
  const files = sources(root, code);
  if (!files.some((f) => code.test(f.file))) throw new Error("no source files that it can read");
  if (files.length > MAX_FILES) throw new Error(`the project has more than ${MAX_FILES} source files`);
  const key = createHash("sha256")
    .update(JSON.stringify([kind, files]))
    .digest("hex")
    .slice(0, 32);
  const home = indexHome();
  const dir = path.join(home, key);
  const failed = path.join(home, `${key}.failed`);
  if (existsSync(dir)) {
    const now = new Date();
    utimesSync(dir, now, now);
    return dir;
  }
  // The same code fails again the same way: do not spend minutes on it for every question.
  if (existsSync(failed) && Date.now() - statSync(failed).mtimeMs < DAY) throw new Error(readFileSync(failed, "utf8"));
  let p = building.get(key);
  if (!p) {
    p = (async () => {
      mkdirSync(home, { recursive: true, mode: 0o700 });
      prune(home);
      const work = mkdtempSync(path.join(home, "new-"));
      try {
        for (const { file } of files) {
          const to = path.join(work, "src", file);
          mkdirSync(path.dirname(to), { recursive: true });
          copyFileSync(path.join(root, file), to);
        }
        await build(work);
        try {
          renameSync(work, dir);
        } catch (e) {
          if (!existsSync(dir)) throw e; // another levi was faster
        }
        return dir;
      } catch (e) {
        writeFileSync(failed, (e as Error).message.slice(0, 500), { mode: 0o600 });
        throw e;
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    })().finally(() => building.delete(key));
    building.set(key, p);
  }
  return p;
}
