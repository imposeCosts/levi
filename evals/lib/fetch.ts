import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, globSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { type Case, caseDir, EVALS_DIR, type Source } from "./cases.ts";

/**
 * Upstream sources are downloaded from GitHub at the pinned commit (never a
 * branch or tag), cached under evals/.cache, and every file the cases use is
 * checked against evals/sources.lock.json. `--update-lock` writes new hashes;
 * without it a missing or different hash is an error.
 */
const CACHE = path.join(EVALS_DIR, ".cache");
const LOCK = path.join(EVALS_DIR, "sources.lock.json");

type Lock = Record<string, Record<string, string>>;
const readLock = (): Lock => (existsSync(LOCK) ? (JSON.parse(readFileSync(LOCK, "utf8")) as Lock) : {});
const sha256 = (file: string) => `sha256:${createHash("sha256").update(readFileSync(file)).digest("hex")}`;

async function download(url: string): Promise<Buffer> {
  const r = await fetch(url, { headers: { "user-agent": "levi-evals" }, redirect: "follow" });
  if (!r.ok) throw new Error(`GET ${url}: HTTP ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

/** The whole repo at `ref`, extracted once into the cache. */
export async function repoAt(repo: string, ref: string): Promise<string> {
  const dir = path.join(CACHE, `${repo.replace("/", "__")}@${ref}`);
  if (existsSync(path.join(dir, ".complete"))) return dir;
  rmSync(dir, { recursive: true, force: true });
  const tmp = `${dir}.part`;
  rmSync(tmp, { recursive: true, force: true });
  mkdirSync(tmp, { recursive: true });
  const tgz = await download(`https://codeload.github.com/${repo}/tar.gz/${ref}`);
  execFileSync("tar", ["-xzf", "-", "-C", tmp, "--strip-components=1"], { input: tgz, maxBuffer: 1 << 30 });
  writeFileSync(path.join(tmp, ".complete"), `${repo}@${ref}\n`);
  renameSync(tmp, dir);
  return dir;
}

function filesOf(root: string, include: string[]): string[] {
  const out = new Set<string>();
  for (const g of include.filter((x) => !x.startsWith("!"))) {
    for (const f of globSync(g, { cwd: root })) if (statSync(path.join(root, f)).isFile()) out.add(f.split(path.sep).join("/"));
  }
  // "!pattern" removes matches again (e.g. "*.go", "!*_test.go").
  for (const g of include.filter((x) => x.startsWith("!"))) {
    for (const f of globSync(g.slice(1), { cwd: root })) out.delete(f.split(path.sep).join("/"));
  }
  if (!out.size) throw new Error(`no files match ${include.join(", ")} in ${root}`);
  return [...out].sort();
}

/**
 * Copy the case's vulnerable sources (and extras) into `dest`, verifying hashes.
 * Returns the number of files copied.
 */
export async function materializeSources(c: Case, dest: string, opts: { updateLock?: boolean } = {}): Promise<number> {
  const lock = readLock();
  let changed = false;
  let n = 0;
  const sources: Source[] = [{ repo: c.source.repo, ref: c.source.vulnerable, include: c.source.include, dest: c.source.dest }, ...c.extra];
  for (const s of sources) {
    const root = await repoAt(s.repo, s.ref);
    const key = `${s.repo}@${s.ref}`;
    const entry = (lock[key] ??= {});
    for (const f of filesOf(root, s.include)) {
      const h = sha256(path.join(root, f));
      if (entry[f] === undefined || opts.updateLock) {
        if (!opts.updateLock) throw new Error(`${key}:${f} is not in sources.lock.json (run \`pnpm eval:fetch --update-lock\` after reviewing the case)`);
        if (entry[f] !== h) changed = true;
        entry[f] = h;
      } else if (entry[f] !== h) {
        throw new Error(`${key}:${f} does not match sources.lock.json (expected ${entry[f]}, got ${h})`);
      }
      const to = path.join(dest, s.dest, f);
      mkdirSync(path.dirname(to), { recursive: true });
      cpSync(path.join(root, f), to);
      n++;
    }
  }
  if (changed) writeFileSync(LOCK, `${JSON.stringify(sortKeys(lock), null, 2)}\n`);
  return n;
}

/** Download the upstream fix commit as a diff and keep only `patchPaths`. */
export async function fetchUpstreamPatch(c: Case): Promise<string> {
  const diff = (await download(`https://github.com/${c.source.repo}/commit/${c.source.fix}.diff`)).toString("utf8");
  const keep = new Set(c.patchPaths);
  const parts = diff.split(/^(?=diff --git )/m).filter((p) => {
    const m = /^diff --git a\/(\S+) b\//.exec(p);
    return m && keep.has(m[1]!);
  });
  const missing = c.patchPaths.filter((p) => !parts.some((x) => x.startsWith(`diff --git a/${p} `)));
  if (missing.length) throw new Error(`${c.id}: upstream fix ${c.source.fix.slice(0, 12)} does not touch ${missing.join(", ")}`);
  return parts.join("");
}

export function upstreamPatchFile(c: Case): string {
  return path.join(caseDir(c), "upstream.patch");
}

function sortKeys(l: Lock): Lock {
  return Object.fromEntries(
    Object.keys(l)
      .sort()
      .map((k) => [
        k,
        Object.fromEntries(
          Object.keys(l[k]!)
            .sort()
            .map((f) => [f, l[k]![f]!]),
        ),
      ]),
  );
}
