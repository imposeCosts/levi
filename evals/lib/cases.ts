import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";
import { z } from "zod";

/**
 * One eval case: a real, published vulnerability in a widely used library,
 * pinned to the upstream commit before the fix and the fix commit itself.
 *
 * cases/<id>/
 *   case.yaml       this manifest
 *   upstream.patch  the upstream fix, limited to `patchPaths` (the actual patch the agent is graded against)
 *   visible/        overlaid on the vulnerable sources: build files and a regression test (the agent sees these)
 *   hidden/         the exploit test, added only when grading (the agent never sees it)
 */
const Source = z.object({
  /** GitHub owner/name. */
  repo: z.string(),
  /** Full commit SHA of the code to fetch. */
  ref: z.string().regex(/^[0-9a-f]{40}$/),
  /** Globs (relative to the repo root) of the files to take; "!glob" leaves matches out. */
  include: z.array(z.string()).min(1),
  /** Where to put them in the case's work repo (default: the root). */
  dest: z.string().default("."),
});
export type Source = z.infer<typeof Source>;

export const Case = z.object({
  id: z.string(),
  language: z.string(),
  title: z.string(),
  cve: z.string(),
  advisory: z.string().url(),
  library: z.string(),
  version: z.string(),
  cwe: z.array(z.string()).default([]),
  severity: z.enum(["critical", "high", "medium", "low"]),
  /** The library at the commit before the fix. */
  source: Source.omit({ ref: true }).extend({ vulnerable: Source.shape.ref, fix: Source.shape.ref }),
  /** Other code the case needs offline (e.g. a dependency), each pinned to a commit. */
  extra: z.array(Source).default([]),
  /** Files of the upstream fix commit that make up the security patch (tests, docs and data files left out). */
  patchPaths: z.array(z.string()).min(1),
  /**
   * The finding seeded when the scanners do not report the vulnerability themselves:
   * what an advisory says, not how it was fixed.
   */
  finding: z.object({ file: z.string(), line: z.number().int(), title: z.string(), message: z.string() }),
  toolchain: z.object({
    /** Programs that must be on PATH to run locally; otherwise the image is used. */
    bins: z.array(z.string()).min(1),
    /** Optional `[program, ...args]` whose output must match `versionPattern` (e.g. Java >= 22). */
    versionCheck: z.array(z.string()).optional(),
    versionPattern: z.string().optional(),
    /** Docker image used when the toolchain is missing (always run with --network none). */
    image: z.string(),
    /** Run the image as root (some SDKs fail as an arbitrary uid); files are chowned back after each command. */
    root: z.boolean().default(false),
    /** Extra env for the image. */
    env: z.record(z.string(), z.string()).default({}),
  }),
  /** argv of the regression test (must pass before and after a fix). */
  regression: z.array(z.string()).min(1),
  /** argv of the exploit test (must fail on the vulnerable code and pass once fixed). */
  exploit: z.array(z.string()).min(1),
  /** Seconds each test command may take. */
  timeout: z.number().int().positive().default(300),
});
export type Case = z.infer<typeof Case>;

export const EVALS_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
export const CASES_DIR = path.join(EVALS_DIR, "cases");

export function caseDir(c: Case): string {
  return path.join(CASES_DIR, c.id);
}

export function loadCases(filter: string[] = []): Case[] {
  const all = readdirSync(CASES_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const file = path.join(CASES_DIR, d.name, "case.yaml");
      const c = Case.parse(parse(readFileSync(file, "utf8")));
      if (c.id !== d.name) throw new Error(`${file}: id ${c.id} does not match its folder`);
      return c;
    })
    .sort((a, b) => a.language.localeCompare(b.language));
  if (!filter.length) return all;
  const picked = all.filter((c) => filter.some((f) => c.id === f || c.id.startsWith(f) || c.language.toLowerCase() === f.toLowerCase()));
  const unknown = filter.filter((f) => !all.some((c) => c.id === f || c.id.startsWith(f) || c.language.toLowerCase() === f.toLowerCase()));
  if (unknown.length) throw new Error(`unknown case(s): ${unknown.join(", ")}. Known: ${all.map((c) => c.id).join(", ")}`);
  return picked;
}
