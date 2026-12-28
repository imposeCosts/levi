import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { EcosystemId } from "../config/schema.js";
import type { PackageRef } from "./ecosystems.js";
import { bun, type Entry, gradle, pdm, pipfile, pnpmPackages, pylock } from "./more-locks.js";

/**
 * Minimal lockfile readers: package name + resolved version for every entry.
 * Used to diff a lockfile before/after an update so that every new or changed
 * transitive package goes through the supply-chain gate too.
 */
export type LockParser = (text: string) => Array<{ name: string; version: string }>;

const npmLock: LockParser = (text) => {
  const j = JSON.parse(text);
  const out: Array<{ name: string; version: string }> = [];
  for (const [key, v] of Object.entries<{ version?: string; link?: boolean; name?: string }>(j.packages ?? {})) {
    if (!key || v.link || !v.version) continue;
    const name = v.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    out.push({ name, version: v.version });
  }
  // lockfileVersion 1
  const walk = (deps: Record<string, { version?: string; dependencies?: object }> | undefined) => {
    for (const [name, v] of Object.entries(deps ?? {})) {
      if (v.version && !v.version.startsWith("file:")) out.push({ name, version: v.version });
      walk(v.dependencies as never);
    }
  };
  if (!j.packages) walk(j.dependencies);
  return out;
};

const pnpmLock: LockParser = (text) => {
  const out: Array<{ name: string; version: string }> = [];
  for (const [key] of pnpmPackages(text)) {
    // v9: "name@1.2.3" or "@scope/name@1.2.3(peer@x)"; v6: "/name@1.2.3"
    const k = key.replace(/^\//, "").replace(/\(.*$/, "");
    const at = k.lastIndexOf("@");
    if (at > 0) out.push({ name: k.slice(0, at), version: k.slice(at + 1) });
  }
  return out;
};

const yarnLock: LockParser = (text) => {
  const out: Array<{ name: string; version: string }> = [];
  let names: string[] = [];
  for (const line of text.split("\n")) {
    if (/^\S.*:$/.test(line) && !line.startsWith("__metadata")) {
      names = line
        .slice(0, -1)
        .split(/,\s*/)
        .map((s) => s.replace(/^"|"$/g, ""))
        .map((s) => s.slice(0, s.lastIndexOf("@") > 0 ? s.lastIndexOf("@") : s.length));
    } else {
      const m = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
      if (m && names[0]) out.push({ name: names[0], version: m[1]! });
    }
  }
  return out;
};

/** uv.lock, poetry.lock and Cargo.lock all use [[package]] name/version tables. */
const tomlPackages: LockParser = (text) => {
  const out: Array<{ name: string; version: string }> = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (name && version) out.push({ name, version });
  }
  return out;
};

const goSum: LockParser = (text) => {
  const out: Array<{ name: string; version: string }> = [];
  for (const line of text.split("\n")) {
    const [mod, ver] = line.trim().split(/\s+/);
    if (!mod || !ver || ver.endsWith("/go.mod")) continue;
    out.push({ name: mod, version: ver.replace(/^v/, "") });
  }
  return out;
};

const gemfileLock: LockParser = (text) => {
  const out: Array<{ name: string; version: string }> = [];
  let inSpecs = false;
  for (const line of text.split("\n")) {
    if (/^\s{2}specs:/.test(line)) inSpecs = true;
    else if (/^\S/.test(line)) inSpecs = false;
    else if (inSpecs) {
      const m = /^ {4}([^\s(]+) \(([^)]+)\)$/.exec(line);
      if (m) out.push({ name: m[1]!, version: m[2]!.split("-")[0]! });
    }
  }
  return out;
};

const composerLock: LockParser = (text) => {
  const j = JSON.parse(text);
  return [...(j.packages ?? []), ...(j["packages-dev"] ?? [])]
    .filter((p: { name?: string; version?: string }) => p.name && p.version)
    .map((p: { name: string; version: string }) => ({ name: p.name, version: p.version.replace(/^v/, "") }));
};

const nugetLock: LockParser = (text) => {
  const j = JSON.parse(text);
  const out: Array<{ name: string; version: string }> = [];
  for (const fw of Object.values<Record<string, { resolved?: string }>>(j.dependencies ?? {}))
    for (const [name, v] of Object.entries(fw)) if (v.resolved) out.push({ name, version: v.resolved });
  return out;
};

const named = (parse: (text: string) => Entry[]): LockParser => (text) => parse(text).filter((e) => !e.local);

export const LOCKFILES: Array<{ file: string; ecosystem: EcosystemId; parse: LockParser }> = [
  { file: "package-lock.json", ecosystem: "npm", parse: npmLock },
  { file: "npm-shrinkwrap.json", ecosystem: "npm", parse: npmLock },
  { file: "pnpm-lock.yaml", ecosystem: "npm", parse: pnpmLock },
  { file: "yarn.lock", ecosystem: "npm", parse: yarnLock },
  { file: "uv.lock", ecosystem: "pypi", parse: tomlPackages },
  { file: "poetry.lock", ecosystem: "pypi", parse: tomlPackages },
  { file: "Cargo.lock", ecosystem: "cargo", parse: tomlPackages },
  { file: "go.sum", ecosystem: "go", parse: goSum },
  { file: "Gemfile.lock", ecosystem: "rubygems", parse: gemfileLock },
  { file: "composer.lock", ecosystem: "packagist", parse: composerLock },
  { file: "packages.lock.json", ecosystem: "nuget", parse: nugetLock },
  { file: "bun.lock", ecosystem: "npm", parse: named(bun) },
  { file: "Pipfile.lock", ecosystem: "pypi", parse: named(pipfile) },
  { file: "pdm.lock", ecosystem: "pypi", parse: named(pdm) },
  { file: "pylock.toml", ecosystem: "pypi", parse: named(pylock) },
  { file: "gradle.lockfile", ecosystem: "maven", parse: named(gradle) },
];

/** Every package in every recognised lockfile directly under `dir`. An unreadable lockfile contributes no packages. */
export function readLockfiles(dir: string, files: string[] = LOCKFILES.map((l) => l.file)): PackageRef[] {
  return readLockfilesChecked(dir, files).packages;
}

/**
 * Like readLockfiles, and also lists the lockfiles that exist but could not be
 * parsed. A gate comparing lockfiles must not read "could not parse" as "no changes".
 */
export function readLockfilesChecked(
  dir: string,
  files: string[] = LOCKFILES.map((l) => l.file),
): { packages: PackageRef[]; errors: Array<{ file: string; error: string }> } {
  const out = new Map<string, PackageRef>();
  const errors: Array<{ file: string; error: string }> = [];
  for (const lf of LOCKFILES) {
    if (!files.includes(lf.file)) continue;
    const f = path.join(dir, lf.file);
    if (!existsSync(f)) continue;
    try {
      for (const p of lf.parse(readFileSync(f, "utf8"))) {
        const ref = { ecosystem: lf.ecosystem, name: p.name, version: p.version };
        out.set(`${ref.ecosystem}:${ref.name}@${ref.version}`, ref);
      }
    } catch (e) {
      errors.push({ file: lf.file, error: (e as Error).message.slice(0, 200) });
    }
  }
  return { packages: [...out.values()], errors };
}

/** Packages present in `after` but not (at that version) in `before`. */
export function lockDiff(before: PackageRef[], after: PackageRef[]): { added: PackageRef[]; changed: Array<PackageRef & { from: string }> } {
  const prev = new Map<string, Set<string>>();
  for (const p of before) {
    const k = `${p.ecosystem}:${p.name}`;
    if (!prev.has(k)) prev.set(k, new Set());
    prev.get(k)!.add(p.version);
  }
  const added: PackageRef[] = [];
  const changed: Array<PackageRef & { from: string }> = [];
  for (const p of after) {
    const old = prev.get(`${p.ecosystem}:${p.name}`);
    if (!old) added.push(p);
    else if (!old.has(p.version)) changed.push({ ...p, from: [...old].join(",") });
  }
  return { added, changed };
}
