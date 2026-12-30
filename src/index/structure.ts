import { lstatSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Config } from "../config/schema.js";
import { sastBinary } from "../scanners/run.js";
import { run } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";

/** Search by the structure of the code, with the opengrep (or semgrep) that scans need anyway. */

export const LANGUAGES = {
  javascript: /\.[cm]?jsx?$/i,
  typescript: /\.[cm]?[jt]sx?$/i,
  python: /\.py$/i,
  go: /\.go$/i,
  java: /\.java$/i,
  kotlin: /\.kts?$/i,
  scala: /\.scala$/i,
  ruby: /\.rb$/i,
  php: /\.php$/i,
  csharp: /\.cs$/i,
  rust: /\.rs$/i,
  c: /\.[ch]$/i,
  cpp: /\.(cc|cpp|cxx|hpp|hh|h)$/i,
  swift: /\.swift$/i,
  bash: /\.(sh|bash)$/i,
} as const;
export type Language = keyof typeof LANGUAGES;

/** Files per run: the command line has a limit. */
const CHUNK = 1500;
const MAX_FILES = 12_000;

const Out = z.object({
  results: z.array(z.object({ path: z.string(), start: z.object({ line: z.number().int().positive() }) })),
  errors: z.array(z.object({ level: z.string().optional(), message: z.string().optional(), path: z.string().optional() })).default([]),
});

export async function searchStructure(
  root: string,
  cfg: Config,
  language: Language,
  pattern: string,
  under: string,
): Promise<{ hits: Array<{ file: string; line: number }>; files: number; left: number; unread: number }> {
  const bin = await sastBinary({ ...cfg, scanners: { ...cfg.scanners, sast: cfg.scanners.sast === "off" ? "auto" : cfg.scanners.sast } });
  if (!bin) throw new Error("neither opengrep nor semgrep is installed; use search_code");
  // Every file is named: ignored files are never opened, and a .semgrepignore in the project hides nothing.
  const all = (visibleFiles(root) ?? []).filter(
    (f) => (under === "" || f === under || f.startsWith(`${under}/`)) && LANGUAGES[language].test(f) && lstatSync(path.join(root, f), { throwIfNoEntry: false })?.isFile(),
  );
  const files = all.slice(0, MAX_FILES);
  const hits: Array<{ file: string; line: number }> = [];
  const unread = new Set<string>();
  for (let i = 0; i < files.length; i += CHUNK) {
    const args = [
      "scan",
      "--json",
      "--quiet",
      "--disable-version-check",
      ...(bin === "semgrep" ? ["--metrics=off"] : []),
      `--lang=${language}`,
      `--pattern=${pattern}`,
      ...files.slice(i, i + CHUNK).map((f) => `./${f}`),
    ];
    const r = await run(bin, args, { cwd: root, timeoutMs: 120_000 });
    const start = r.stdout.indexOf("{");
    if (start < 0) throw new Error(`${bin}: ${r.timedOut ? "took more than two minutes" : (r.stderr.trim().split("\n").filter(Boolean).slice(-3).join(" ") || `exit ${r.exitCode}`).slice(0, 400)}`);
    const out = Out.parse(JSON.parse(r.stdout.slice(start)));
    // A pattern that it cannot read must not look like "no matches".
    const bad = out.errors.find((e) => e.level === "error" && !e.path);
    if (bad || (r.exitCode > 1 && !out.results.length)) throw new Error(`${bin}: ${(bad?.message ?? `exit ${r.exitCode}`).slice(0, 400)}`);
    for (const e of out.errors) if (e.path) unread.add(e.path);
    for (const x of out.results) hits.push({ file: x.path.replace(/^\.\//, ""), line: x.start.line });
  }
  const seen = new Set<string>();
  return { hits: hits.filter((h) => !seen.has(`${h.file}:${h.line}`) && seen.add(`${h.file}:${h.line}`)), files: files.length, left: all.length - files.length, unread: unread.size };
}
