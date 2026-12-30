import { readFileSync } from "node:fs";
import { answerKey, cachedAnswer, saveAnswer } from "../agents/answer-cache.js";
import { Estimate, type LedgerEntry, severityRank } from "../config/schema.js";
import { isSecretFinding } from "../scanners/normalize.js";
import { isIgnored } from "../util/gitignore.js";
import { log } from "../util/log.js";
import { confine } from "../util/paths.js";
import { activeModel, decisionSettings, estimate, inputHash } from "./client.js";
import { CODE_VULNERABLE, codeState, FINDING_REAL, findingState, type Question } from "./questions.js";

/** Estimates during a scan: for files before agents read them, and for findings before agents verify them. */

/** Lines kept on each side of a line that matters. */
const FILE_CONTEXT = 5;
const FINDING_CONTEXT = 30;
const MAX_EXCERPT = 7_500;

/** The parts of a file around lines that match, up to a size; its beginning when nothing matches. */
export function excerpt(text: string, signs: RegExp[]): string {
  if (text.length <= MAX_EXCERPT) return text;
  const lines = text.split("\n");
  const keep = new Set<number>();
  let size = 0;
  for (let i = 0; i < lines.length && size < MAX_EXCERPT; i++) {
    if (!signs.some((s) => s.test(lines[i]!))) continue;
    for (let j = Math.max(0, i - FILE_CONTEXT); j <= Math.min(lines.length - 1, i + FILE_CONTEXT); j++) {
      if (keep.has(j) || size + lines[j]!.length + 1 > MAX_EXCERPT) continue;
      keep.add(j);
      size += lines[j]!.length + 1;
    }
  }
  if (!keep.size) return text.slice(0, MAX_EXCERPT);
  const at = [...keep].sort((a, b) => a - b);
  return at.map((n, i) => `${i && at[i - 1] !== n - 1 ? "[...]\n" : ""}${lines[n]}`).join("\n");
}

/** One question after the other, because each uses the whole CPU; stops when the scan's time for it is up. */
async function ask<T>(items: T[], q: Question, state: (t: T) => string | null, done: (t: T, e: Estimate) => void): Promise<number> {
  const s = decisionSettings();
  const model = await activeModel();
  if (!s || !model) return 0;
  const end = Date.now() + s.maxSeconds * 1000;
  let n = 0;
  for (const item of items) {
    if (Date.now() >= end) {
      log.info(`  estimates stopped after ${s.maxSeconds} s (decisions.maxSeconds): ${items.length - n} without one`);
      break;
    }
    const text = state(item);
    if (text === null) continue;
    const key = answerKey(q.id, model, text);
    let e = cachedAnswer("decisions", key, Estimate);
    if (!e) {
      e = await estimate(q, text);
      if (!e && !(await activeModel())) break; // the server is gone
      if (e) saveAnswer("decisions", key, e);
    }
    if (!e) continue;
    done(item, e);
    n++;
  }
  return n;
}

export interface FileRisk {
  file: string;
  p: number;
  model: string;
}

/** How likely each file has a vulnerability, for the first decisions.maxFiles of them. Empty when estimates are off. */
export async function estimateFiles(root: string, files: string[], signs: RegExp[]): Promise<FileRisk[]> {
  const s = decisionSettings();
  if (!s || !files.length || !s.maxFiles || !(await activeModel())) return [];
  const some = files.slice(0, s.maxFiles);
  log.step(`estimating the risk of ${some.length} file(s) with the local decision model`);
  const out: FileRisk[] = [];
  await ask(
    some,
    CODE_VULNERABLE,
    (file) => {
      try {
        return codeState(file, excerpt(readFileSync(confine(root, file), "utf8"), signs));
      } catch {
        return null;
      }
    },
    (file, e) => out.push({ file, p: e.p, model: e.model }),
  );
  return out;
}

/** What a file's estimate adds to its place in the queue, 0 to 8. Never less than nothing: code can be written to look harmless. */
export const riskBonus = (p: number) => Math.round(Math.max(0, p - 0.5) * 16);

function stateOf(root: string, f: LedgerEntry): string | null {
  try {
    // The ledger can be a committed file: a path in it is as untrusted as any other.
    if (!f.file || isIgnored(root, f.file)) return null;
    const lines = readFileSync(confine(root, f.file), "utf8").split("\n");
    const at = (f.line ?? 1) - 1;
    return findingState(f, lines.slice(Math.max(0, at - FINDING_CONTEXT), at + FINDING_CONTEXT + 1).join("\n"));
  } catch {
    return null;
  }
}

/** Findings in code; what a secret scanner found is no question of how the code behaves. */
const isCode = (f: LedgerEntry) => !!f.file && !f.packageName && !isSecretFinding(f);

/** Removes estimates about code that has changed since, and all of them when estimates are off. */
export function dropStaleEstimates(root: string, findings: LedgerEntry[]): void {
  const on = decisionSettings() !== null;
  for (const f of findings) {
    if (!f.estimate) continue;
    const text = on ? stateOf(root, f) : null;
    if (text === null || f.estimate.question !== FINDING_REAL.id || f.estimate.input !== inputHash(text)) delete f.estimate;
  }
}

/** How likely each finding is real. Kept with the finding; its status and severity stay as they are. */
export async function estimateFindings(root: string, findings: LedgerEntry[]): Promise<void> {
  const model = await activeModel();
  if (!model) return;
  const todo = findings.filter((f) => isCode(f) && f.estimate?.model !== model).sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  if (!todo.length) return;
  log.step(`estimating ${todo.length} finding(s) with the local decision model`);
  await ask(
    todo,
    FINDING_REAL,
    (f) => stateOf(root, f),
    (f, e) => (f.estimate = e),
  );
}
