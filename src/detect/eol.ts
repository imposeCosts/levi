import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import { ignoredPaths } from "../util/gitignore.js";

/**
 * End-of-life runtimes and frameworks, from endoflife.date. Only the product name is sent (the
 * request is the same for every project); answers are cached for a week in .levi/.work/eol.
 * A runtime past its end of life gets no security fixes, so this is a finding like a CVE:
 * high once support has ended, medium when it ends within six months.
 */

export interface Usage {
  /** endoflife.date product id. */
  product: string;
  label: string;
  version: string;
  file: string;
  line?: number;
}

export interface Cycle {
  cycle: string;
  /** End of security support: a date, or true/false. */
  eol: string | boolean;
  latest?: string;
  lts?: string | boolean;
}

const strip = (v: string) => v.trim().replace(/^v/i, "");
/** The lowest version a declared range allows: ">=18 <21" → 18, "^20.1" → 20.1, "~3.9" → 3.9, "3.11.4" → 3.11.4. */
export function lowestVersion(range: string): string | null {
  const m = /(\d+(?:\.\d+){0,2})/.exec(range.replace(/\s+/g, " "));
  return m?.[1] ?? null;
}

/** Version declarations in the repository, one per product (the first found wins). */
export function detectUsages(root: string): Usage[] {
  const out: Usage[] = [];
  const add = (product: string, label: string, raw: string | undefined, file: string, line?: number) => {
    const v = raw ? lowestVersion(strip(raw)) : null;
    if (v && !out.some((u) => u.product === product)) out.push({ product, label, version: v, file, line });
  };
  const candidates = [
    ".nvmrc",
    ".node-version",
    "package.json",
    ".python-version",
    "pyproject.toml",
    "runtime.txt",
    "go.mod",
    ".ruby-version",
    "Gemfile.lock",
    "composer.json",
    "requirements.txt",
    "global.json",
    "Dockerfile",
    ".tool-versions",
  ].filter((f) => existsSync(path.join(root, f)));
  let ignored = new Set<string>();
  try {
    ignored = ignoredPaths(root, candidates);
  } catch {
    /* not a git repo */
  }
  const read = (f: string) => (candidates.includes(f) && !ignored.has(f) ? readFileSync(path.join(root, f), "utf8").slice(0, 256_000) : undefined);
  const lineOf = (text: string, idx: number) => text.slice(0, idx).split("\n").length;
  const grab = (file: string, re: RegExp, product: string, label: string) => {
    const t = read(file);
    const m = t ? re.exec(t) : null;
    if (t && m) add(product, label, m[1], file, lineOf(t, m.index));
  };

  // Runtimes
  grab(".nvmrc", /^\s*v?(\d[\w.]*)/m, "nodejs", "Node.js");
  grab(".node-version", /^\s*v?(\d[\w.]*)/m, "nodejs", "Node.js");
  grab(".tool-versions", /^nodejs\s+(\S+)/m, "nodejs", "Node.js");
  const pkgText = read("package.json");
  let pkg: { engines?: { node?: string }; dependencies?: Record<string, string>; devDependencies?: Record<string, string> } = {};
  try {
    pkg = pkgText ? JSON.parse(pkgText) : {};
  } catch {
    /* not JSON */
  }
  if (pkg.engines?.node && pkgText) add("nodejs", "Node.js", pkg.engines.node, "package.json", lineOf(pkgText, pkgText.indexOf('"node"')));
  grab(".python-version", /^\s*(\d[\w.]*)/m, "python", "Python");
  grab(".tool-versions", /^python\s+(\S+)/m, "python", "Python");
  grab("runtime.txt", /python-(\d[\w.]*)/, "python", "Python");
  grab("pyproject.toml", /^requires-python\s*=\s*["']([^"']+)["']/m, "python", "Python");
  grab("go.mod", /^go\s+(\d[\w.]*)/m, "go", "Go");
  grab(".ruby-version", /^\s*(?:ruby-)?(\d[\w.]*)/m, "ruby", "Ruby");
  grab(".tool-versions", /^ruby\s+(\S+)/m, "ruby", "Ruby");
  grab("composer.json", /"php"\s*:\s*"([^"]+)"/, "php", "PHP");
  grab("global.json", /"version"\s*:\s*"(\d+\.\d+)/, "dotnet", ".NET");
  // Base images: FROM node:16-alpine, python:3.7-slim, ruby:2.7, php:7.4-fpm, golang:1.19
  const docker = read("Dockerfile");
  if (docker) {
    const images: Array<[RegExp, string, string]> = [
      [/^FROM\s+(?:\S+\/)?node:(\d[\w.]*)/im, "nodejs", "Node.js"],
      [/^FROM\s+(?:\S+\/)?python:(\d[\w.]*)/im, "python", "Python"],
      [/^FROM\s+(?:\S+\/)?golang:(\d[\w.]*)/im, "go", "Go"],
      [/^FROM\s+(?:\S+\/)?ruby:(\d[\w.]*)/im, "ruby", "Ruby"],
      [/^FROM\s+(?:\S+\/)?php:(\d[\w.]*)/im, "php", "PHP"],
    ];
    for (const [re, product, label] of images) {
      const m = re.exec(docker);
      if (m) add(product, label, m[1], "Dockerfile", lineOf(docker, m.index));
    }
  }

  // Frameworks
  const deps = { ...pkg.devDependencies, ...pkg.dependencies };
  const npmFrameworks: Array<[string, string, string]> = [
    ["@angular/core", "angular", "Angular"],
    ["vue", "vue", "Vue"],
    ["next", "nextjs", "Next.js"],
    ["nuxt", "nuxt", "Nuxt"],
    ["electron", "electron", "Electron"],
  ];
  for (const [name, product, label] of npmFrameworks) {
    if (deps[name] && pkgText) add(product, label, deps[name], "package.json", lineOf(pkgText, pkgText.indexOf(`"${name}"`)));
  }
  grab("requirements.txt", /^django\s*[=~<>!]=*\s*(\d[\w.]*)/im, "django", "Django");
  grab("pyproject.toml", /["']django\s*[=~<>!]=*\s*(\d[\w.]*)/i, "django", "Django");
  grab("Gemfile.lock", /^\s{4}rails \((\d[\w.]*)\)/m, "rails", "Ruby on Rails");
  grab("composer.json", /"laravel\/framework"\s*:\s*"([^"]+)"/, "laravel", "Laravel");
  grab("composer.json", /"symfony\/framework-bundle"\s*:\s*"([^"]+)"/, "symfony", "Symfony");
  return out;
}

/** The release cycle a version belongs to: the longest cycle id that is a prefix of it. */
export function cycleFor(version: string, cycles: Cycle[]): Cycle | null {
  const v = version.split(".");
  let best: Cycle | null = null;
  for (const c of cycles) {
    const parts = String(c.cycle).split(".");
    if (parts.length > v.length) continue;
    if (parts.every((p, i) => p === v[i]) && (!best || parts.length > String(best.cycle).split(".").length)) best = c;
  }
  return best;
}

/** Severity for a cycle on `now`: null while supported for more than six months. */
export function eolSeverity(c: Cycle, now = new Date()): { severity: Severity; ended: boolean; date?: string } | null {
  if (c.eol === false) return null;
  if (c.eol === true) return { severity: "high", ended: true };
  const end = new Date(`${c.eol}T00:00:00Z`);
  if (Number.isNaN(end.getTime())) return null;
  if (end.getTime() <= now.getTime()) return { severity: "high", ended: true, date: c.eol };
  const sixMonths = 183 * 24 * 3600 * 1000;
  if (end.getTime() - now.getTime() <= sixMonths) return { severity: "medium", ended: false, date: c.eol };
  return null;
}

/** Newest cycle still supported, to suggest as the target. */
export function supportedTarget(cycles: Cycle[], now = new Date()): Cycle | null {
  return cycles.find((c) => eolSeverity(c, now) === null && (c.eol === false || typeof c.eol === "string")) ?? null;
}

export function eolFinding(u: Usage, c: Cycle, cycles: Cycle[], now = new Date()): Finding | null {
  const s = eolSeverity(c, now);
  if (!s) return null;
  const target = supportedTarget(cycles, now);
  const ruleId = `levi.eol.${u.product}`;
  const when = s.ended ? `reached end of life${s.date ? ` on ${s.date}` : ""}` : `reaches end of life on ${s.date}`;
  return {
    fingerprint: fingerprint({ tool: "levi-eol", ruleId, file: u.file, snippet: `${u.product}@${c.cycle}` }),
    tool: "levi-eol",
    ruleId,
    category: "end-of-life",
    title: `${u.label} ${c.cycle} ${when}`,
    message: `${u.label} ${u.version} (declared in ${u.file}) is on the ${c.cycle} release line, which ${s.ended ? "no longer gets" : "will soon stop getting"} security fixes.${target ? ` Upgrade to ${u.label} ${target.cycle}${target.latest ? ` (latest ${target.latest})` : ""}.` : ""} Run \`levi upgrade ${u.product}${target ? `@${target.cycle}` : ""}\`.`,
    severity: s.severity,
    scannerSeverity: s.severity,
    file: u.file,
    line: u.line,
    fixedVersions: target ? [target.latest ?? target.cycle] : [],
    cwe: ["CWE-1104"],
    owaspTop10: ["A03"],
    asvs: ["V15"],
    helpUri: `https://endoflife.date/${u.product}`,
    absorbed: [],
  };
}

const WEEK = 7 * 24 * 3600 * 1000;

/** Release cycles for a product, from the cache or endoflife.date. Null when offline and uncached. */
export async function fetchCycles(product: string, cacheDir: string, fetcher: typeof fetch = fetch): Promise<Cycle[] | null> {
  if (!/^[a-z0-9-]+$/.test(product)) return null;
  const file = path.join(cacheDir, `${product}.json`);
  let stale: Cycle[] | null = null;
  try {
    const cached = JSON.parse(readFileSync(file, "utf8")) as { at: number; cycles: Cycle[] };
    if (Date.now() - cached.at < WEEK) return cached.cycles;
    stale = cached.cycles;
  } catch {
    /* no cache */
  }
  try {
    const r = await fetcher(`https://endoflife.date/api/${product}.json`, { signal: AbortSignal.timeout(15_000), headers: { accept: "application/json" } });
    if (!r.ok) return stale;
    const cycles = ((await r.json()) as Cycle[]).filter((c) => c && c.cycle !== undefined).map((c) => ({ cycle: String(c.cycle), eol: c.eol, latest: c.latest, lts: c.lts }));
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(file, JSON.stringify({ at: Date.now(), cycles }));
    return cycles;
  } catch {
    return stale;
  }
}

/** The EOL scanner: findings, and a note when some products could not be checked. */
export async function runEol(root: string, workDir: string, fetcher?: typeof fetch, now = new Date()): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const usages = detectUsages(root);
  const findings: Finding[] = [];
  const missed: string[] = [];
  for (const u of usages) {
    const cycles = await fetchCycles(u.product, path.join(workDir, "eol"), fetcher);
    if (!cycles) {
      missed.push(u.product);
      continue;
    }
    const c = cycleFor(u.version, cycles);
    const f = c ? eolFinding(u, c, cycles, now) : null;
    if (f) findings.push(f);
  }
  // Only a complete check may mark earlier EOL findings fixed.
  return missed.length ? { findings, note: `end-of-life data unavailable for ${missed.join(", ")} (offline?)`, tools: [] } : { findings, tools: ["levi-eol"] };
}
