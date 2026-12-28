import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { EcosystemId } from "../config/schema.js";

/**
 * Names that look like a popular package: a typing mistake that somebody may have registered.
 * Compares with a list that ships with levi (data/popular-packages.json); nothing is looked up.
 */
const FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "data", "popular-packages.json");
/** Only the best known are worth imitating; the rest of the list says "this name is known, leave it alone". */
const TARGETS = 1500;
const MIN_LENGTH = 5;

interface Names {
  known: Set<string>;
  targets: Array<{ name: string; bare: string }>;
}
let lists: Record<string, string[]> | null = null;
const cache = new Map<string, Names>();

/** What is left of a name without the marks people forget: "@babel/core", "babel-core" and "babel_core" are alike. */
const bare = (n: string) => n.toLowerCase().replace(/[-_./@]/g, "");
const lower = (e: string, n: string) => (e === "pypi" ? n.toLowerCase().replace(/[-_.]+/g, "-") : n.toLowerCase());

function names(ecosystem: string): Names {
  let hit = cache.get(ecosystem);
  if (!hit) {
    lists ??= JSON.parse(readFileSync(FILE, "utf8")) as Record<string, string[]>;
    const list = Array.isArray(lists[ecosystem]) ? lists[ecosystem] : [];
    hit = { known: new Set(list.map((n) => lower(ecosystem, n))), targets: list.slice(0, TARGETS).map((name) => ({ name, bare: bare(name) })) };
    cache.set(ecosystem, hit);
  }
  return hit;
}

/** One letter added, left out or changed, or two neighbours swapped. */
export function oneSlip(a: string, b: string): boolean {
  if (a === b) return false;
  const [s, l] = a.length <= b.length ? [a, b] : [b, a];
  if (l.length - s.length > 1) return false;
  let i = 0;
  while (i < s.length && s[i] === l[i]) i++;
  if (s.length < l.length) return s.slice(i) === l.slice(i + 1);
  return s.slice(i + 1) === l.slice(i + 1) || (s[i] === l[i + 1] && s[i + 1] === l[i] && s.slice(i + 2) === l.slice(i + 2));
}

/** The popular package this name could be mistaken for, or null. */
export function lookalike(ecosystem: EcosystemId, name: string): string | null {
  const { known, targets } = names(ecosystem);
  if (!targets.length || known.has(lower(ecosystem, name))) return null;
  // A package inside a scope belongs to whoever owns the scope: only the scope itself can be misspelled.
  const scope = /^(@[^/]+)\//.exec(name)?.[1];
  if (scope && targets.some((t) => t.name.startsWith(`${scope}/`))) return null;
  const b = bare(name);
  if (b.length < MIN_LENGTH) return null;
  const raw = name.toLowerCase();
  return targets.find((t) => t.name.length >= MIN_LENGTH && oneSlip(raw, t.name))?.name ?? targets.find((t) => t.bare === b || (t.bare.length >= MIN_LENGTH && oneSlip(b, t.bare)))?.name ?? null;
}
