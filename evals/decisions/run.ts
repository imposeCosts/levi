#!/usr/bin/env node
/**
 * Does the decision model behind `decisions.url` know anything about vulnerable code? No agent, no Docker.
 *
 *   pnpm eval:decisions [--sample 60 | --all] [--url http://127.0.0.1:8031]
 *
 * Five questions per CVE at some seconds each on a CPU: --all takes about an hour on a laptop.
 *
 * PatchEval-Verified holds the vulnerable and the fixed functions of 230 CVEs.
 * scan  code-vulnerable on both versions. A useful model scores the vulnerable one higher.
 * fix   fix-complete on the upstream fix, on that fix reversed, and on the fix of another CVE.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { z } from "zod";
import { EVALS_DIR } from "../lib/cases.ts";
import { CACHE, COMMIT, loadDataset } from "../patcheval/lib.ts";
import type * as Client from "../../src/decisions/client.ts";
import type * as Questions from "../../src/decisions/questions.ts";
import { auroc, bootstrap, brier, percentile, type Scored } from "./stats.ts";

const { values: opt } = parseArgs({ options: { sample: { type: "string", default: "60" }, all: { type: "boolean", default: false }, url: { type: "string", default: "http://127.0.0.1:8031" } } });

// levi's own client, with settings of this run only.
const home = mkdtempSync(path.join(os.tmpdir(), "levi-decisions-"));
process.on("exit", () => rmSync(home, { recursive: true, force: true }));
mkdirSync(path.join(home, "levi"));
writeFileSync(path.join(home, "levi", "config.yaml"), JSON.stringify({ decisions: { enabled: true, url: opt.url } }));
process.env.XDG_CONFIG_HOME = home;
const dist = <T>(rel: string): Promise<T> => import(new URL(`../../dist/decisions/${rel}`, import.meta.url).href) as Promise<T>;
const { activeModel, estimate } = await dist<typeof Client>("client.js");
const { CODE_VULNERABLE, codeState, FIX_COMPLETE, fixState } = await dist<typeof Questions>("questions.js");

const Func = z.object({ file_path: z.string(), snippet: z.string() });
const Case = z.object({ cve_id: z.string(), cve_description: z.string(), cwe_info: z.record(z.string(), z.unknown()), vul_func: z.array(Func).min(1), fix_func: z.array(Func).default([]) });

await loadDataset(); // downloads it when needed, and checks its hash
const raw = z.array(z.unknown()).parse(JSON.parse(readFileSync(path.join(CACHE, `${COMMIT}.json`), "utf8")));
const usable = raw.flatMap((c) => {
  const p = Case.safeParse(c);
  if (!p.success || !p.data.fix_func.length) return [];
  const text = (fs: Array<z.infer<typeof Func>>) => fs.map((f) => f.snippet).join("\n\n");
  const d = p.data;
  const [before, after] = [text(d.vul_func), text(d.fix_func)];
  return before === after
    ? []
    : [{ id: d.cve_id, file: d.vul_func[0]!.file_path, before, after, problem: { title: "Reported vulnerability", message: d.cve_description, cwe: Object.keys(d.cwe_info) } }];
});
// The same random CVEs every time: the dataset is sorted, so its first ones would all be alike.
const order = (id: string) => createHash("sha256").update(`levi ${id}`).digest("hex");
const cases = usable.sort((a, b) => order(a.id).localeCompare(order(b.id))).slice(0, opt.all ? undefined : Number(opt.sample));

function diff(file: string, a: string, b: string): string {
  writeFileSync(path.join(home, "a"), `${a}\n`);
  writeFileSync(path.join(home, "b"), `${b}\n`);
  const r = spawnSync("diff", ["-U5", "--label", `a/${file}`, "--label", `b/${file}`, path.join(home, "a"), path.join(home, "b")], { encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 1) throw new Error(`diff failed: ${r.stderr}`);
  return r.stdout;
}

const model = await activeModel();
if (!model) process.exit(1);
console.log(`${model}: ${cases.length} CVEs with both versions (${raw.length} in the dataset)`);

const ms: number[] = [];
async function ask(q: Questions.Question, state: string): Promise<number | null> {
  const t = performance.now();
  const e = await estimate(q, state);
  if (e) ms.push(performance.now() - t);
  else if (!(await activeModel())) throw new Error("the server stopped answering: no result");
  return e?.p ?? null;
}

const scan: Scored[] = [];
const reversed: Scored[] = [];
const foreign: Scored[] = [];
let refused = 0;
for (const [i, c] of cases.entries()) {
  const other = cases[(i + 1) % cases.length]!;
  const forward = diff(c.file, c.before, c.after);
  const answers = [
    await ask(CODE_VULNERABLE, codeState(c.file, c.before)),
    await ask(CODE_VULNERABLE, codeState(c.file, c.after)),
    await ask(FIX_COMPLETE, fixState(c.problem, forward)),
    await ask(FIX_COMPLETE, fixState(c.problem, diff(c.file, c.after, c.before))),
    await ask(FIX_COMPLETE, fixState(c.problem, diff(other.file, other.before, other.after))),
  ];
  // Whole cases only, so that both sides of every comparison hold the same CVEs.
  if (answers.some((a) => a === null)) {
    refused++;
    continue;
  }
  const [vul, fixed, good, back, wrong] = answers as number[];
  scan.push({ id: c.id, yes: vul!, no: fixed! });
  reversed.push({ id: c.id, yes: good!, no: back! });
  foreign.push({ id: c.id, yes: good!, no: wrong! });
  if ((i + 1) % 10 === 0) console.log(`  ${i + 1}/${cases.length}`);
}
if (!scan.length) throw new Error("no case was answered");

const paired = (s: Scored[]) => s.reduce((n, x) => n + (x.yes > x.no ? 1 : x.yes === x.no ? 0.5 : 0), 0) / s.length;
const row = (name: string, s: Scored[]) => {
  const cell = (f: (s: Scored[]) => number) => {
    const [lo, hi] = bootstrap(s, f);
    return `${f(s).toFixed(3)} (${lo.toFixed(3)}–${hi.toFixed(3)})`;
  };
  return `| ${name} | ${s.length} | ${cell(paired)} | ${cell(auroc)} | ${cell(brier)} |`;
};
const low = bootstrap(scan, auroc)[0];
const out = [
  `# Decision model on PatchEval-Verified: ${model}`,
  "",
  `Dataset ${COMMIT.slice(0, 12)}, ${scan.length} of ${usable.length} CVEs${refused ? `; ${refused} left out because the server refused a question` : ""}. In brackets: 95% interval, resampled by CVE.`,
  "",
  "| question | CVEs | right one higher | AUROC | Brier |",
  "|---|---|---|---|---|",
  row("scan: vulnerable or fixed code", scan),
  row("fix: upstream fix or the same reversed", reversed),
  row("fix: upstream fix or another CVE's", foreign),
  "",
  "Guessing gives 0.5, 0.5 and 0.25. The wrong fixes here are easy to tell from real ones; fixes that fail in practice are subtler.",
  "",
  `Time per question: median ${(percentile(ms, 0.5) / 1000).toFixed(1)} s, 95th percentile ${(percentile(ms, 0.95) / 1000).toFixed(1)} s (${os.cpus()[0]?.model.trim() ?? "unknown CPU"}, ${os.availableParallelism()} threads).`,
  "",
  `Ordering by default needs a lower AUROC bound above 0.60 for the scan question: ${low.toFixed(3)}, **${low > 0.6 ? "met" : "not met"}**.`,
  "",
].join("\n");
const file = path.join(EVALS_DIR, "results", `decisions-${new Date().toISOString().slice(0, 19).replaceAll(":", "-")}`);
mkdirSync(path.dirname(file), { recursive: true });
writeFileSync(`${file}.md`, out);
writeFileSync(`${file}.json`, `${JSON.stringify({ model, commit: COMMIT, scan, reversed, foreign, refused, ms }, null, 1)}\n`);
console.log(`\n${out}\n${file}.md`);
