import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { log } from "../util/log.js";
import { installPinned } from "../util/pinned.js";

/** levi's own rule pack, shipped next to dist/ and src/. */
export const BUILTIN_RULES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "rules");

/** Rules other people wrote. levi never ships them: the user downloads them by name, under their licence. */
export interface RulePack {
  name: string;
  repo: string;
  /** Pinned: rules decide what a scan reports, so a new version is taken deliberately. */
  commit: string;
  date: string;
  licence: string;
  /** Shown before the download. */
  terms: string;
  /** Its security rules say so in their metadata, and are not in folders of that name. Goes before their ids. */
  prefix?: string;
}

export const RULE_PACKS: RulePack[] = [
  {
    name: "opengrep-rules",
    repo: "https://github.com/opengrep/opengrep-rules",
    commit: "f1d2b562b414783763fd02a6ed2736eaed622efa",
    date: "2025-01-26",
    licence: "LGPL 2.1 with the Commons Clause",
    terms: "You may not sell a product or service whose value comes substantially from these rules.",
  },
  {
    name: "semgrep-rules",
    repo: "https://github.com/semgrep/semgrep-rules",
    commit: "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3",
    date: "2026-12-14",
    licence: "Semgrep Rules License 1.0 (https://semgrep.dev/legal/rules-license)",
    terms: "Only for your own internal business purposes: you may not distribute these rules or offer them to others as a service.",
  },
  {
    name: "trailofbits-rules",
    repo: "https://github.com/trailofbits/semgrep-rules",
    commit: "31390b3a99c04c81522d1b37c8d1900aa2dd4094",
    date: "2025-11-12",
    licence: "AGPL 3.0",
    terms: "If you pass these rules on, or offer a changed version over a network, you must share their source under the same licence.",
    prefix: "trailofbits",
  },
];

export const rulesHome = () => path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share"), "levi", "rules");
const packDir = (p: RulePack) => path.join(rulesHome(), p.name, p.commit);
/** Its security rules in one file: Semgrep takes minutes to load them from a thousand. */
const packFile = (p: RulePack) => path.join(packDir(p), "levi-rules.json");
export const packInstalled = (p: RulePack) => existsSync(packFile(p));

/** Returns the number of rules. The pack's own files, with its licence, stay next to the merged one. */
export async function installPack(p: RulePack, repo = p.repo): Promise<number> {
  const home = path.join(rulesHome(), p.name);
  const dir = await installPinned(repo, p.commit, home);
  const rules = p.prefix ? markedRules(dir, p.prefix) : securityDirs(dir).flatMap((d) => rulesIn(d, dir));
  if (!rules.length) throw new Error("no security rules in it");
  writeAtomic(packFile(p), JSON.stringify({ rules }));
  for (const old of readdirSync(home)) if (old !== p.commit) rmSync(path.join(home, old), { recursive: true, force: true });
  return rules.length;
}

/** The pack's "security" folders. The others hold style, performance and correctness rules. */
function securityDirs(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (!e.isDirectory() || e.name === "scripts" || e.name.startsWith(".")) continue;
    const sub = path.join(dir, e.name);
    if (e.name === "security") out.push(sub);
    else out.push(...securityDirs(sub));
  }
  return out.sort();
}

const DOCS = ["*.md", "*.mdx", "*.rst", "*.adoc"];

/**
 * The rules that call themselves security rules. The registry has the same prefix in their ids.
 * Those that read any text skip documentation: they would report each example command in it.
 */
function markedRules(dir: string, prefix: string): object[] {
  const folders = readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith("."));
  return folders
    .map((e) => e.name)
    .sort()
    .flatMap((name) => rulesIn(path.join(dir, name), dir))
    .filter((r) => r.metadata?.category === "security")
    .map((r) => ({ ...r, id: `${prefix}.${r.id}`, ...(r.languages?.some((l) => l === "generic" || l === "regex") && !r.paths ? { paths: { exclude: DOCS } } : {}) }));
}

interface PackRule {
  id: string;
  languages?: string[];
  paths?: object;
  metadata?: { category?: unknown };
}

/** The rules in a folder, with the folder in their id, as the scanners do it themselves: python.lang.security.x */
function rulesIn(dir: string, top: string): PackRule[] {
  const out: PackRule[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const file = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...rulesIn(file, top));
    if (!e.isFile() || !/\.ya?ml$/.test(e.name) || /\.test\.ya?ml$/.test(e.name)) continue;
    let rules: unknown;
    try {
      rules = (YAML.parse(readFileSync(file, "utf8")) as { rules?: unknown } | null)?.rules;
    } catch (err) {
      log.warn(`left out ${path.relative(top, file)}: ${(err as Error).message.split("\n")[0]}`);
    }
    // Next to the rules are their examples, some of them YAML, too.
    if (!Array.isArray(rules)) continue;
    const prefix = path.relative(top, dir).split(path.sep).join(".");
    for (const r of rules as Array<{ id?: unknown } | null>) if (typeof r?.id === "string") out.push({ ...r, id: `${prefix}.${r.id}` });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Packs of the Semgrep registry (p/default)
// ---------------------------------------------------------------------------

/** p/ is a pack, r/ a rule, s/ a user's snippet. */
const REGISTRY = /^[prs]\/[\w.-]+$/;
const WEEK = 7 * 86_400_000;

/** In the user's own folder, not in .levi/: a repository could commit an empty pack there and hide its findings. */
const registryDir = () => path.join(rulesHome(), "levi-registry");
const slug = (name: string) => name.replace("/", "-");
const copyFile = (name: string, hash: string) => path.join(registryDir(), `${slug(name)}@${hash}.yaml`);

function readJson<T>(file: string): T | null {
  try {
    return JSON.parse(readFileSync(file, "utf8")) as T;
  } catch {
    return null;
  }
}

function writeAtomic(file: string, text: string): void {
  mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, text);
  renameSync(tmp, file);
}

/** Copies nobody has scanned with for a month. */
function prune(name: string, keep: string): void {
  for (const f of readdirSync(registryDir())) {
    const file = path.join(registryDir(), f);
    if (f.startsWith(`${slug(name)}@`) && file !== keep && Date.now() - statSync(file).mtimeMs > 30 * 86_400_000) rmSync(file, { force: true });
  }
}

/** The registry answers with YAML or JSON, depending on the client; scanners read both. An empty pack would hide everything. */
function hasRules(text: string): boolean {
  if (!text.trimStart().startsWith("{")) return /^rules:\s*\n\s*- /m.test(text);
  try {
    const { rules } = JSON.parse(text) as { rules?: unknown };
    return Array.isArray(rules) && rules.length > 0;
  } catch {
    return false;
  }
}

async function download(name: string): Promise<string> {
  const r = await fetch(`https://semgrep.dev/c/${name}`, { signal: AbortSignal.timeout(60_000) });
  if (!r.ok) throw new Error(`semgrep.dev answered ${r.status}`);
  const text = await r.text();
  if (!hasRules(text)) throw new Error("semgrep.dev sent no rules");
  const hash = createHash("sha256").update(text).digest("hex").slice(0, 16);
  const file = copyFile(name, hash);
  writeAtomic(file, text);
  writeAtomic(path.join(registryDir(), `${slug(name)}.json`), JSON.stringify({ hash, at: Date.now() }));
  prune(name, file);
  return hash;
}

/**
 * A saved copy of a registry pack. Packs change at any time, so a full scan (`refresh`) takes a new
 * copy once a week, and the checks of a fix use the copy of the project's last full scan: a finding
 * must be gone because the code changed, not because the rule did.
 */
async function registryCopy(name: string, project: string, refresh: boolean): Promise<string> {
  const latest = readJson<{ hash: string; at: number }>(path.join(registryDir(), `${slug(name)}.json`));
  const usedFile = path.join(registryDir(), "projects", `${createHash("sha256").update(path.resolve(project)).digest("hex").slice(0, 16)}-${slug(name)}.json`);
  const have = (hash?: string) => (hash && existsSync(copyFile(name, hash)) ? hash : null);
  const saved = have(latest?.hash);
  let hash = refresh ? null : (have(readJson<{ hash: string }>(usedFile)?.hash) ?? saved);
  if (!hash && saved && Date.now() - latest!.at < WEEK) hash = saved;
  if (!hash) {
    try {
      hash = await download(name);
    } catch (e) {
      if (!saved) throw e;
      log.warn(`${name}: no new copy (${(e as Error).message}); using the one of ${new Date(latest!.at).toISOString().slice(0, 10)}`);
      hash = saved;
    }
  }
  if (refresh) writeAtomic(usedFile, JSON.stringify({ hash }));
  return copyFile(name, hash);
}

// ---------------------------------------------------------------------------
// scanners.rules -> what the scanner loads
// ---------------------------------------------------------------------------

export interface RuleSource {
  /** As written in scanners.rules. */
  name: string;
  configs: string[];
  /** Why it cannot be used now. */
  error?: string;
}

/** Names that are not paths. */
export const isNamedRules = (r: string) => r === "builtin" || r === "auto" || REGISTRY.test(r) || RULE_PACKS.some((p) => p.name === r);

export async function ruleSources(
  bin: "opengrep" | "semgrep",
  configured: string[],
  opts: { project: string; refresh: boolean; /** Semgrep's snap cannot read hidden folders, so it fetches packs itself. */ snap?: boolean },
): Promise<{ sources: RuleSource[]; /** Packs in scanners.rules that are not on this machine. */ missing: string[] }> {
  const missing: string[] = [];
  const sources = await Promise.all(
    [...new Set(configured)].map(async (name): Promise<RuleSource | null> => {
      if (name === "builtin") return { name, configs: [BUILTIN_RULES] };
      if (name === "auto" && bin === "opengrep") {
        log.warn('scanners.rules: "auto" is skipped with opengrep: it sends your project\'s address to semgrep.dev. Use "p/default"');
        return null;
      }
      const pack = RULE_PACKS.find((p) => p.name === name);
      if (pack) {
        if (packInstalled(pack)) return { name, configs: [packFile(pack)] };
        missing.push(name);
        return null;
      }
      if (!REGISTRY.test(name) || opts.snap) return { name, configs: [name] };
      try {
        return { name, configs: [await registryCopy(name, opts.project, opts.refresh)] };
      } catch (e) {
        return { name, configs: [], error: `could not download it: ${(e as Error).message}` };
      }
    }),
  );
  if (missing.length) log.debug(`rule packs not installed: ${missing.join(", ")} (levi setup)`);
  return { sources: sources.filter((s) => s !== null), missing };
}
