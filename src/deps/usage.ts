import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import type { Finding } from "../config/schema.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * Is a vulnerable package used? For Go, osv-scanner follows the calls (see parseOsvScannerJson). For
 * npm this only looks where your own code imports the package. Neither lowers a severity: they tell
 * you where to look first. Offline, text only.
 */
const CODE = /\.([cm]?[jt]sx?|vue|svelte|astro)$/;
const IMPORT = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire(?:\.resolve)?\s*\(\s*)(["'`])((?:@[\w.-]+\/)?[\w.-]+)(?:\/[^"'`]*)?\1/g;
const MAX = 1024 * 1024;

/** package → the first place that imports it. */
export function npmImports(root: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const f of (visibleFiles(root) ?? []).filter((x) => CODE.test(x) && !x.split("/").some((d) => IGNORED_DIRS.has(d)))) {
    const abs = path.join(root, f);
    let text: string;
    try {
      if (statSync(abs).size > MAX) continue;
      text = readFileSync(abs, "utf8");
    } catch {
      continue; // deleted
    }
    for (const m of text.matchAll(IMPORT)) if (!out.has(m[2]!)) out.set(m[2]!, `${f}:${text.slice(0, m.index).split("\n").length}`);
  }
  return out;
}

/** The names every package.json of the project declares. */
function declared(root: string): Set<string> {
  const out = new Set<string>();
  for (const f of (visibleFiles(root) ?? []).filter((x) => path.posix.basename(x) === "package.json" && !x.includes("node_modules/"))) {
    try {
      const j = JSON.parse(readFileSync(path.join(root, f), "utf8")) as Record<string, object | undefined>;
      for (const k of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) for (const n of Object.keys(j[k] ?? {})) out.add(n);
    } catch {
      /* unreadable: its packages stay "not known" */
    }
  }
  return out;
}

const isNpm = (f: Finding) => f.category === "vulnerable-dependency" && !!f.packageName && !f.usage && /\(npm\)\s*$/.test(f.message);

/** Fills `usage` for npm packages. A transitive one stays unknown: another package may well call it. */
export function markUsage(root: string, findings: Finding[]): void {
  const todo = findings.filter(isNpm);
  if (!todo.length) return;
  const [imports, direct] = [npmImports(root), declared(root)];
  for (const f of todo) {
    const at = imports.get(f.packageName!);
    if (at) f.usage = { status: "imported", at };
    else if (direct.has(f.packageName!)) f.usage = { status: "not-imported" };
  }
}

/** For people and agents, in a few words. */
export function usageText(u: Finding["usage"]): string | undefined {
  if (!u) return undefined;
  return u.status === "called" ? "vulnerable code is called" : u.status === "not-called" ? "vulnerable code not called" : u.status === "imported" ? `imported at ${u.at}` : "no import found";
}
