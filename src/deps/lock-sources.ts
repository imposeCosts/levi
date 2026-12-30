import path from "node:path";
import type { EcosystemId } from "../config/schema.js";
import { LOCKFILES } from "./lockfile.js";
import { bun, elsewhere, type Entry, gradle, join, LISTED, pdm, pipfile, pnpmPackages, pylock } from "./more-locks.js";
import type { PackageRef } from "./ecosystems.js";

/**
 * Where a lockfile says each package comes from. Name and version are not enough when someone
 * else wrote the lockfile: it can point a known version at another host, or swap its hash.
 */
export interface LockedPackage extends PackageRef {
  /** Download location and hash, as recorded. Undefined when the format does not say. */
  source?: string;
  /** Set when the package does not come from the public registry the gate asks about. */
  elsewhere?: string;
}

function npm(text: string): Entry[] {
  type V = { version?: string; link?: boolean; name?: string; resolved?: string; integrity?: string; dependencies?: Record<string, V> };
  const j = JSON.parse(text) as { packages?: Record<string, V>; dependencies?: Record<string, V> };
  const out: Entry[] = [];
  const add = (name: string, v: V) => v.version && out.push({ name, version: v.version, source: join(v.resolved, v.integrity), elsewhere: elsewhere(v.resolved) });
  if (j.packages) {
    for (const [key, v] of Object.entries(j.packages)) {
      const i = key.lastIndexOf("node_modules/");
      if (i < 0) continue;
      if (v.link) out.push({ name: key.slice(i + 13), version: "", local: true });
      else add(v.name ?? key.slice(i + 13), v);
    }
  } else {
    const walk = (d?: Record<string, V>) => Object.entries(d ?? {}).forEach(([n, v]) => (add(n, v), walk(v.dependencies)));
    walk(j.dependencies);
  }
  return out;
}

function pnpm(text: string): Entry[] {
  return pnpmPackages<{ version?: string; resolution?: { integrity?: string; tarball?: string; repo?: string; commit?: string; type?: string; directory?: string } }>(text).flatMap(([key, v]) => {
    const k = key.replace(/^\//, "").replace(/\(.*$/, "");
    const at = k.indexOf("@", 1);
    if (at < 0) return [];
    const r = v?.resolution ?? {};
    const spec = k.slice(at + 1);
    const plain = /^\d/.test(spec);
    return [
      {
        name: k.slice(0, at),
        version: plain ? spec : (v?.version ?? spec),
        source: join(r.tarball, r.repo, r.commit, r.integrity),
        elsewhere: r.repo || r.type === "git" ? "git" : (elsewhere(r.tarball) ?? (plain ? undefined : elsewhere(spec))),
        local: !!r.directory || /^(file|link):/.test(spec),
      },
    ];
  });
}

function yarn(text: string): Entry[] {
  const out: Entry[] = [];
  // One block per package; both Yarn 1 and Yarn 2+ start a block at column 0 and end its header with ":".
  for (const block of text.split(/\n(?=\S)/)) {
    const head = /^("?)(.+?)\1:\s*$/m.exec(block.split("\n")[0] ?? "")?.[2];
    const version = /^\s+version:?\s+"?([^"\s]+)"?/m.exec(block)?.[1];
    if (!head || !version || head.startsWith("__metadata")) continue;
    const first = head.split(/,\s*/)[0]!.replace(/^"|"$/g, "");
    const resolved = /^\s+resolved\s+"([^"]+)"/m.exec(block)?.[1];
    const resolution = /^\s+resolution:\s+"([^"]+)"/m.exec(block)?.[1];
    const spec = resolution ?? first;
    const at = spec.indexOf("@", 1);
    const name = at > 0 ? spec.slice(0, at) : spec;
    const proto = resolution ? spec.slice(at + 1) : undefined;
    // An alias ("a@npm:b@1") installs b: gate what is installed.
    const alias = !resolution ? /^[^@]*@npm:((?:@[^/]+\/)?[^@]+)@/.exec(first.slice(1))?.[1] : undefined;
    out.push({
      name: alias ?? name,
      version,
      source: join(resolved ?? resolution, /^\s+(?:integrity|checksum):?\s+"?([^"\s]+)/m.exec(block)?.[1]),
      elsewhere: resolved ? elsewhere(resolved) : proto && !/^(npm|workspace|patch|portal|link|file|virtual):/.test(proto) ? elsewhere(proto) : undefined,
      local: !!proto && /^(workspace|portal|link|file):/.test(proto),
    });
  }
  return out;
}

function toml(kind: "cargo" | "uv" | "poetry") {
  return (text: string): Entry[] =>
    text
      .split(/^\[\[package\]\]\s*$/m)
      .slice(1)
      .flatMap((block) => {
        const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
        const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
        if (!name || !version) return [];
        const files = [...block.matchAll(/(?:hash|checksum)\s*=\s*"([^"]+)"/g)]
          .map((m) => m[1]!)
          .sort((a, b) => (a < b ? -1 : 1))
          .join(",");
        if (kind === "cargo") {
          const src = /^source\s*=\s*"([^"]+)"/m.exec(block)?.[1];
          const official = !!src && /^(registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|sparse\+https:\/\/index\.crates\.io\/)/.test(src);
          return [{ name, version, source: join(src, files), local: !src, elsewhere: !src || official ? undefined : src.startsWith("git+") ? "git" : "another registry" }];
        }
        if (kind === "uv") {
          const src = /^source\s*=\s*\{([^}]*)\}/m.exec(block)?.[1] ?? "";
          const m = /(registry|git|url|path|directory|editable|virtual)\s*=\s*"([^"]*)"/.exec(src);
          const local = !!m && ["path", "directory", "editable", "virtual"].includes(m[1]!);
          // Hashes are left out: uv adds entries for new wheels of a version already locked.
          return [{ name, version, source: join(m?.[0]), local, elsewhere: local || !m ? undefined : m[1] === "git" ? "git" : elsewhere(m[2]) }];
        }
        const src = /^\[package\.source\]\s*$([\s\S]*)/m.exec(block)?.[1];
        const type = src && /^type\s*=\s*"([^"]+)"/m.exec(src)?.[1];
        return [
          {
            name,
            version,
            source: join(type, src && /^url\s*=\s*"([^"]+)"/m.exec(src)?.[1]),
            local: type === "directory" || type === "file",
            elsewhere: type === "git" ? "git" : type ? "another source" : undefined,
          },
        ];
      });
}

/** Pins in requirements*.txt. Anything not pinned with == has no version to check. */
function requirements(text: string): Entry[] {
  return text.split("\n").flatMap((l) => {
    const m = /^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)/.exec(l);
    return m ? [{ name: m[1]!, version: m[2]! }] : [];
  });
}

const DETAILED: Record<string, (text: string) => Entry[]> = {
  "package-lock.json": npm,
  "npm-shrinkwrap.json": npm,
  "pnpm-lock.yaml": pnpm,
  "yarn.lock": yarn,
  "uv.lock": toml("uv"),
  "poetry.lock": toml("poetry"),
  "Cargo.lock": toml("cargo"),
  "bun.lock": bun,
  "Pipfile.lock": pipfile,
  "pdm.lock": pdm,
  "pylock.toml": pylock,
  "gradle.lockfile": gradle,
};

const REQUIREMENTS = /^requirements[\w.-]*\.txt$/;
/** Lockfiles levi cannot read: a change in one cannot be gated. */
const UNREADABLE = new Set(["bun.lockb"]);

/** The name a parser is registered under: "pylock.dev.toml" and "buildscript-gradle.lockfile" are variants. */
const lockName = (file: string) =>
  path.posix
    .basename(file)
    .replace(/^pylock\.[^.]+\.toml$/, "pylock.toml")
    .replace(/^[\w-]+-gradle\.lockfile$/, "gradle.lockfile");

/** "listed": levi can read it, but has no sources to gate that ecosystem's packages. */
export const lockKind = (file: string): "read" | "listed" | "unreadable" | null => {
  const b = lockName(file);
  if (LOCKFILES.some((l) => l.file === b) || REQUIREMENTS.test(b)) return "read";
  return Object.hasOwn(LISTED, b) ? "listed" : UNREADABLE.has(b) ? "unreadable" : null;
};

/** Packages of a "listed" lockfile, with the purl type. Throws when it cannot be parsed. */
export function listedPackages(file: string, text: string): Array<{ type: string; name: string; version: string }> {
  const l = LISTED[lockName(file)]!;
  const out = l.parse(text);
  if (out.length === 0 && text.length > 2000) throw new Error("no packages found in a file that is not empty");
  return out.map((p) => ({ type: l.type, ...p }));
}

/** Throws when the file cannot be parsed: a gate must not read that as "nothing changed". */
export const lockedPackages = (file: string, text: string): LockedPackage[] => readLock(file, text).packages;

/** `local`: the names a lockfile links to the project's own directories. */
export function readLock(file: string, text: string): { packages: LockedPackage[]; local: string[] } {
  const b = lockName(file);
  if (REQUIREMENTS.test(b)) return { packages: requirements(text).map((e) => ({ ecosystem: "pypi" as const, ...e })), local: [] };
  const lf = LOCKFILES.find((l) => l.file === b);
  if (!lf) throw new Error(`no parser for ${b}`);
  const eco: EcosystemId = lf.ecosystem;
  const entries: Entry[] = (DETAILED[b] ?? lf.parse)(text);
  if (entries.length === 0 && text.length > 2000) throw new Error("no packages found in a file that is not empty");
  return { packages: entries.filter((e) => !e.local).map(({ local: _l, ...e }) => ({ ecosystem: eco, ...e })), local: entries.filter((e) => e.local).map((e) => e.name) };
}

export interface LockChanges {
  /** New packages and new versions, each once. */
  packages: Array<LockedPackage & { from?: string }>;
  /** Versions that were locked before, now with another download location or hash. */
  swapped: LockedPackage[];
}

/** Compare every lockfile of two states of a repository. A lockfile that only moved changes nothing. */
export function compareLocks(before: Map<string, LockedPackage[]>, after: Map<string, LockedPackage[]>): LockChanges {
  const id = (p: PackageRef) => `${p.ecosystem}:${p.name}`;
  const versions = new Map<string, Set<string>>();
  const sources = new Map<string, Set<string>>();
  for (const [file, pkgs] of before) {
    for (const p of pkgs) {
      versions.set(id(p), (versions.get(id(p)) ?? new Set()).add(p.version));
      // Formats record sources differently: compare within one kind of lockfile.
      const k = `${lockName(file)}|${id(p)}@${p.version}`;
      if (p.source) sources.set(k, (sources.get(k) ?? new Set()).add(p.source));
    }
  }
  const packages = new Map<string, LockedPackage & { from?: string }>();
  const swapped = new Map<string, LockedPackage>();
  for (const [file, pkgs] of after) {
    for (const p of pkgs) {
      const key = `${id(p)}@${p.version}`;
      const old = versions.get(id(p));
      if (!old?.has(p.version)) {
        const prev = packages.get(key);
        packages.set(key, { ...p, from: old ? [...old].at(-1) : undefined, elsewhere: p.elsewhere ?? prev?.elsewhere });
        continue;
      }
      const was = sources.get(`${lockName(file)}|${key}`);
      if (was && (!p.source || !was.has(p.source))) swapped.set(key, p);
    }
  }
  return { packages: [...packages.values()], swapped: [...swapped.values()] };
}
