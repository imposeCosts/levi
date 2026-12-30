import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { run } from "../util/exec.js";
import { readTarGz, readZip } from "./archive.js";
import type { PackageRef } from "./ecosystems.js";
import { fetchJson, UA } from "./sources.js";

/**
 * What is inside published npm, PyPI and Cargo packages. Archives are downloaded from the registry's
 * own host, checked against its sha256 and read in memory; nothing in them is run or installed.
 */

export type Contents = Map<string, Buffer>;
export type ContentsResult = { ok: true; changes: string[] } | { ok: false; error: string };

const MAX_DOWNLOAD = 40 * 1024 * 1024;
export const hasContents = (p: { ecosystem: string }) => p.ecosystem === "pypi" || p.ecosystem === "cargo";

/** `digest`: what the registry says the file hashes to, in hex. Anything else is refused. */
export async function download(url: string, host: string, digest: string, alg: "sha256" | "sha512" = "sha256"): Promise<Buffer> {
  const u = new URL(url);
  if (u.protocol !== "https:" || u.hostname !== host) throw new Error(`unexpected download host ${u.hostname}`);
  if (!(alg === "sha256" ? /^[0-9a-f]{64}$/ : /^[0-9a-f]{128}$/).test(digest)) throw new Error(`the registry gave no ${alg}`);
  const res = await fetch(u, { headers: { "user-agent": UA }, redirect: "error", signal: AbortSignal.timeout(60_000) });
  if (!res.ok || !res.body) throw new Error(`download failed: HTTP ${res.status}`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += c.length;
    if (size > MAX_DOWNLOAD) throw new Error("archive is larger than 40 MB");
    chunks.push(c);
  }
  const data = Buffer.concat(chunks);
  if (createHash(alg).update(data).digest("hex") !== digest) throw new Error(`archive does not match the registry's ${alg}`);
  return data;
}

interface PypiFile {
  packagetype?: string;
  filename?: string;
  url?: string;
  size?: number;
  digests?: { sha256?: string };
}

/** The wheel most installs would get: pure Python first, then Linux x86-64, then whatever is there. */
function pickWheel(files: PypiFile[]): PypiFile | undefined {
  const wheels = files.filter((f) => f.packagetype === "bdist_wheel");
  return wheels.find((f) => f.filename?.endsWith("-none-any.whl")) ?? wheels.find((f) => /manylinux.*x86_64\.whl$/.test(f.filename ?? "")) ?? wheels[0];
}

const cache = new Map<string, Promise<Contents>>();

/** Files of one published version. PyPI: "sdist/..." and "wheel/...", because their contents differ. */
export function packageContents(p: PackageRef): Promise<Contents> {
  const key = `${p.ecosystem}:${p.name}@${p.version}`;
  let hit = cache.get(key);
  if (!hit) {
    hit = load(p);
    // Two versions of a few packages at a time are enough; archives are large.
    if (cache.size >= 8) cache.delete(cache.keys().next().value!);
    cache.set(key, hit);
    hit.catch(() => cache.delete(key));
  }
  return hit;
}

/** A published file as it came from the registry, checked against its hash. */
export interface Archive {
  kind: "npm" | "crate" | "sdist" | "wheel";
  data: Buffer;
}
const archives = new Map<string, Promise<Archive[]>>();

export function packageArchives(p: PackageRef): Promise<Archive[]> {
  const key = `${p.ecosystem}:${p.name}@${p.version}`;
  let hit = archives.get(key);
  if (!hit) {
    hit = fetchArchives(p);
    if (archives.size >= 4) archives.delete(archives.keys().next().value!);
    archives.set(key, hit);
    hit.catch(() => archives.delete(key));
  }
  return hit;
}

async function load(p: PackageRef): Promise<Contents> {
  const out: Contents = new Map();
  const stripTop = (n: string) => n.slice(n.indexOf("/") + 1);
  for (const { kind, data } of await packageArchives(p)) {
    if (kind === "wheel") for (const [n, b] of readZip(data)) out.set(`wheel/${n.replace(/^[^/]+\.(dist-info|data)\//, "$1/")}`, b);
    else for (const [n, b] of readTarGz(data)) out.set(kind === "sdist" ? `sdist/${stripTop(n)}` : stripTop(n), b);
  }
  if (out.size === 0 && p.ecosystem !== "cargo") throw new Error(p.ecosystem === "npm" ? "the archive is empty" : "no source archive or wheel to read");
  return out;
}

async function fetchArchives(p: PackageRef): Promise<Archive[]> {
  if (p.ecosystem === "cargo") {
    if (!/^[\w-]+$/.test(p.name) || !/^[\w.+-]+$/.test(p.version)) throw new Error("unexpected crate name or version");
    const meta = await fetchJson<{ version?: { checksum?: string } }>(`https://crates.io/api/v1/crates/${p.name}/${encodeURIComponent(p.version)}`);
    const data = await download(`https://static.crates.io/crates/${p.name}/${p.name}-${encodeURIComponent(p.version)}.crate`, "static.crates.io", meta.data?.version?.checksum ?? "");
    return [{ kind: "crate", data }];
  }
  if (p.ecosystem === "npm") {
    const name = p.name.startsWith("@") ? `@${encodeURIComponent(p.name.slice(1))}` : encodeURIComponent(p.name);
    const meta = await fetchJson<{ dist?: { tarball?: string; integrity?: string } }>(`https://registry.npmjs.org/${name}/${encodeURIComponent(p.version)}`);
    const sha512 = /(?:^|\s)sha512-([A-Za-z0-9+/=]+)/.exec(meta.data?.dist?.integrity ?? "")?.[1] ?? "";
    const data = await download(meta.data?.dist?.tarball ?? "https://missing.invalid", "registry.npmjs.org", Buffer.from(sha512, "base64").toString("hex"), "sha512");
    return [{ kind: "npm", data }];
  }
  if (p.ecosystem !== "pypi") throw new Error(`package contents are not available for ${p.ecosystem}`);
  const meta = await fetchJson<{ urls?: PypiFile[] }>(`https://pypi.org/pypi/${encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}/json`);
  const urls = meta.data?.urls ?? [];
  const sdist = urls.find((f) => f.packagetype === "sdist" && /\.(tar\.gz|tgz)$/.test(f.filename ?? ""));
  const wheel = pickWheel(urls);
  const out: Archive[] = [];
  for (const [kind, f] of [
    ["sdist", sdist],
    ["wheel", wheel],
  ] as const) {
    if (!f?.url) continue;
    out.push({ kind, data: await download(f.url, "files.pythonhosted.org", f.digests?.sha256 ?? "") });
  }
  if (!out.length) throw new Error("no source archive or wheel to read");
  return out;
}

/** Files that run on install, build or every Python start. */
export function runsByItself(file: string): string | null {
  const f = file.replace(/^(sdist|wheel)\//, "");
  if (f.endsWith(".pth")) return ".pth file (Python runs its import lines at every start)";
  if (file.startsWith("sdist/") && f === "setup.py") return "setup.py (runs on install from source)";
  if (/(^|\/)(sitecustomize|usercustomize)\.py$/.test(f)) return "sitecustomize (runs at every Python start)";
  if (f === "build.rs") return "build.rs (runs at compile time)";
  return null;
}

/** Changes worth a look before adopting `to`. Without `from` (a new package) only startup hooks count. */
export function riskyChanges(to: Contents, from: Contents | null, versions: { to: string; from?: string }): string[] {
  const out: string[] = [];
  // A version bump inside setup.py or build.rs is not a change in behaviour.
  const norm = (b: Buffer, v?: string) => (v ? b.toString("latin1").replaceAll(v, "VERSION") : b.toString("latin1"));
  for (const [file, body] of to) {
    const what = runsByItself(file);
    if (!what) continue;
    const old = from?.get(file);
    if (!from) {
      if (/\.pth$|customize\.py$/.test(file)) out.push(`contains ${file}: ${what}`);
    } else if (!old) {
      out.push(`adds ${file}: ${what}`);
    } else if (norm(body, versions.to) !== norm(old, versions.from)) {
      out.push(`changes ${file}: ${what}`);
    }
  }
  return out;
}

export async function contentsCheck(p: PackageRef & { from?: string }): Promise<ContentsResult> {
  try {
    const [to, from] = await Promise.all([packageContents(p), p.from ? packageContents({ ...p, version: p.from }) : Promise.resolve(null)]);
    return { ok: true, changes: riskyChanges(to, from, { to: p.version, from: p.from }) };
  } catch (e) {
    return { ok: false, error: (e as Error).message.slice(0, 200) };
  }
}

/** A readable diff for the agent: what runs by itself first, then the rest, up to a limit. */
export async function contentsDiff(to: Contents, from: Contents, workDir: string, maxFiles = 60): Promise<string> {
  const names = [...new Set([...from.keys(), ...to.keys()])].filter((n) => !/(^|\/)(dist-info\/RECORD|PKG-INFO|Cargo\.lock|\.cargo_vcs_info\.json)$/.test(n));
  const changed = names.filter((n) => {
    const a = from.get(n);
    const b = to.get(n);
    return !a || !b || !a.equals(b);
  });
  const weight = (n: string) =>
    runsByItself(n) ? 0 : /(^|\/)(pyproject\.toml|setup\.cfg|Cargo\.toml|__init__\.py|entry_points\.txt)$/.test(n) ? 1 : /(^|\/)(tests?|docs?|examples?|benches)\//.test(n) ? 3 : 2;
  changed.sort((a, b) => weight(a) - weight(b) || a.localeCompare(b));
  const list = changed.map((n) => `${!from.has(n) ? "A" : !to.has(n) ? "D" : "M"} ${n}`);
  const out = [`${changed.length} file(s) differ:`, ...list.slice(0, 300), ...(list.length > 300 ? [`... and ${list.length - 300} more`] : []), ""];

  mkdirSync(workDir, { recursive: true });
  const tmp = mkdtempSync(path.join(workDir, "pkg-diff-"));
  try {
    for (const n of changed.slice(0, maxFiles)) {
      const a = from.get(n) ?? Buffer.alloc(0);
      const b = to.get(n) ?? Buffer.alloc(0);
      if (a.includes(0) || b.includes(0)) {
        out.push(`=== ${n}: binary, ${a.length} -> ${b.length} bytes`);
        continue;
      }
      // Fixed names: an archive's own file names never reach the file system.
      writeFileSync(path.join(tmp, "from"), a);
      writeFileSync(path.join(tmp, "to"), b);
      const r = await run("git", ["diff", "--no-index", "--no-color", "--no-ext-diff", "--no-textconv", "-U2", "from", "to"], { cwd: tmp, timeoutMs: 30_000, quiet: true });
      const hunks = r.stdout.indexOf("@@");
      out.push(`=== ${n}`, hunks < 0 ? "(no text difference)" : r.stdout.slice(hunks).slice(0, 12_000));
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  if (changed.length > maxFiles) out.push(`(${changed.length - maxFiles} more changed files not shown)`);
  return out.join("\n");
}
