import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { EVALS_DIR } from "../lib/cases.ts";

/** PatchEval-Verified (github.com/bytedance/PatchEval, Apache-2.0): the case list, pinned. */
export const COMMIT = "1bf8ba8e4750ade0a22e356de667c617d93b9045";
const SHA256 = "65e873923d738221389ed32408c4f5fa75882ea07609c500761207d013da0f62";
const URL_ = `https://raw.githubusercontent.com/bytedance/PatchEval/${COMMIT}/patcheval/datasets/patcheval_verified.json`;
export const CACHE = path.join(EVALS_DIR, ".cache", "patcheval");

// A few entries hold their line numbers as text.
const Func = z.object({ file_path: z.string(), start_line: z.coerce.number().int(), end_line: z.coerce.number().int() });
export const PatchCase = z.object({
  cve_id: z.string().regex(/^CVE-\d{4}-\d+$/),
  cve_description: z.string(),
  cwe_info: z.record(z.string(), z.unknown()),
  repo: z.string().url(),
  programming_language: z.string(),
  /** The vulnerable functions. Never shown to levi, except with --hint. */
  vul_func: z.array(Func),
  image_url: z.string().regex(/^ghcr\.io\/patcheval-cve\/patcheval-cve:cve-\d{4}-\d+$/),
});
export type PatchCase = z.infer<typeof PatchCase>;

export async function loadDataset(): Promise<PatchCase[]> {
  const file = path.join(CACHE, `${COMMIT}.json`);
  if (!existsSync(file)) {
    const r = await fetch(URL_);
    if (!r.ok) throw new Error(`${URL_}: ${r.status}`);
    mkdirSync(CACHE, { recursive: true });
    writeFileSync(file, Buffer.from(await r.arrayBuffer()));
  }
  const bytes = readFileSync(file);
  if (createHash("sha256").update(bytes).digest("hex") !== SHA256) throw new Error(`${file} is not the pinned dataset: delete it and try again`);
  return z.array(PatchCase).parse(JSON.parse(bytes.toString("utf8")));
}

/** Cases by CVE id or language. */
export function pick(all: PatchCase[], want: string[]): PatchCase[] {
  if (!want.length) return all;
  const hit = (c: PatchCase, w: string) => [c.cve_id, c.programming_language].some((x) => x.toLowerCase() === w.toLowerCase());
  const none = want.filter((w) => !all.some((c) => hit(c, w)));
  if (none.length) throw new Error(`no such case or language: ${none.join(", ")}`);
  return all.filter((c) => want.some((w) => hit(c, w)));
}

/** `n` cases, the same ones every time, with each language in turn. */
export function sample(cases: PatchCase[], n: number): PatchCase[] {
  const order = (c: PatchCase) => createHash("sha256").update(`levi ${c.cve_id}`).digest("hex");
  const byLanguage = [...new Set(cases.map((c) => c.programming_language))].sort().map((l) => cases.filter((c) => c.programming_language === l).sort((a, b) => order(a).localeCompare(order(b))));
  const out: PatchCase[] = [];
  for (let i = 0; out.length < Math.min(n, cases.length); i++) for (const list of byLanguage) if (list[i] && out.length < n) out.push(list[i]!);
  return out;
}

/** 95% Wilson interval of k out of n, in percent. */
export function interval(k: number, n: number): [number, number] {
  if (!n) return [0, 100];
  const z2 = 1.96 ** 2;
  const mid = (k / n + z2 / (2 * n)) / (1 + z2 / n);
  const half = (1.96 * Math.sqrt(((k / n) * (1 - k / n)) / n + z2 / (4 * n * n))) / (1 + z2 / n);
  return [Math.max(0, mid - half) * 100, Math.min(1, mid + half) * 100];
}
