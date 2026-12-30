#!/usr/bin/env node
/**
 * levi on PatchEval-Verified: 230 published CVEs in Go, JavaScript and Python, graded in the
 * benchmark's own containers. See README.md. `node evals/patcheval/run.ts --help`
 */
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statfsSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { EVALS_DIR } from "../lib/cases.ts";
import { MODEL_KEY, type Solved } from "../lib/solve.ts";
import { COMMIT, interval, loadDataset, type PatchCase, pick, sample } from "./lib.ts";

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    all: { type: "boolean", default: false },
    sample: { type: "string" },
    validate: { type: "boolean", default: false },
    hint: { type: "boolean", default: false },
    backend: { type: "string", short: "b" },
    model: { type: "string", short: "m" },
    jobs: { type: "string", short: "j", default: "2" },
    minutes: { type: "string", default: "55" },
    resume: { type: "string" },
    "keep-images": { type: "boolean", default: false },
    keep: { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  },
});
if (opt.help) {
  console.log(`usage: pnpm eval:patcheval [CVE|language ...] [options]

  (no selection)         a fixed sample of 9 cases, 3 per language
  --sample <n>           a fixed sample of n cases, also within the languages you name
  --all                  all 230 cases
  -b, --backend <name>   agent backend for every role (default: levi's own choice per role)
  -m, --model <id>       model for that backend (needs -b)
  -j, --jobs <n>         cases at the same time (default 2)
  --minutes <n>          time for levi per case (default 55; the benchmark allows its agents 60)
  --hint                 tell levi the vulnerable function. Easier than the benchmark: not comparable with its table
  --validate             no agent: the exploit test must fail on the vulnerable code; also tries the original fix
  --resume <file.json>   go on with a run: keeps its graded cases, tries the rest and the errors again
  --keep-images          keep the images this run pulled (all 230 need about 500 GB)
  --keep                 keep the work folders`);
  process.exit(0);
}

/** Free space below which no further image is pulled: they unpack to several GB. */
const MIN_FREE_GB = 15;
const GRADE_SEC = 600;
// Not os.tmpdir(): /tmp is often small and in memory.
const WORK = process.env.LEVI_EVAL_TMP ?? "/var/tmp";
const say = (s: string) => process.stderr.write(`${s}\n`);

interface Result {
  cve: string;
  language: string;
  image?: string;
  /** fixed: the benchmark's test passes with levi's patch. error: not graded, no agent could work or the harness failed. */
  outcome: "fixed" | "not fixed" | "no patch" | "error";
  /** The file levi went for is one the original fix is about. */
  rightFile?: boolean;
  patch?: string;
  changed?: string[];
  why?: string;
  usage?: Solved["usage"];
  seconds?: number;
}
interface Run {
  commit: string;
  backend?: string;
  model?: string;
  hint: boolean;
  results: Result[];
}

interface Out {
  code: number | null;
  output: string;
}
const children = new Set<number>();
function run(cmd: string, args: string[], o: { timeoutSec?: number; log?: string } = {}): Promise<Out> {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], detached: true });
    children.add(p.pid!);
    let output = "";
    const take = (b: Buffer) => (output = (output + b).slice(-400_000));
    p.stdout.on("data", take);
    p.stderr.on("data", take);
    const timer = o.timeoutSec ? setTimeout(() => p.kill("SIGTERM"), o.timeoutSec * 1000) : undefined;
    p.once("error", reject);
    p.once("close", (code) => {
      clearTimeout(timer);
      children.delete(p.pid!);
      if (o.log) writeFileSync(o.log, output);
      resolve({ code, output });
    });
  });
}
const docker = (args: string[], timeoutSec?: number) => run("docker", args, { timeoutSec });
const containers = new Set<string>();
for (const s of ["SIGINT", "SIGTERM"] as const) {
  process.once(s, () => {
    for (const pid of children) {
      try {
        process.kill(-pid, "SIGTERM");
      } catch {
        /* gone */
      }
    }
    if (containers.size) execFileSync("docker", ["rm", "-f", ...containers], { stdio: "ignore" });
    process.exit(130);
  });
}

/** Runs a script of the image, as the benchmark's evaluator does. The patch goes where its scripts expect it. */
async function inImage(image: string, script: string, patch?: string): Promise<Out> {
  const name = `levi-patcheval-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
  containers.add(name);
  const mount = patch ? ["-v", `${patch}:/workspace/fix.patch`] : [];
  try {
    return await docker(["run", "--rm", "--init", "--name", name, ...mount, "--entrypoint", "timeout", image, String(GRADE_SEC), "bash", "-lc", `cd /workspace && bash ${script}`], GRADE_SEC + 60);
  } finally {
    await docker(["rm", "-f", name]);
    containers.delete(name);
  }
}

async function pull(image: string): Promise<{ digest: string; ours: boolean }> {
  const had = (await docker(["image", "inspect", image])).code === 0;
  if (!had) {
    const fs = statfsSync("/var/lib/docker", { bigint: false });
    const free = (fs.bavail * fs.bsize) / 1e9;
    if (free < MIN_FREE_GB) throw new Error(`only ${free.toFixed(0)} GB free where Docker keeps images: not pulling more`);
    const r = await docker(["pull", "-q", image]);
    if (r.code !== 0) throw new Error(`docker pull failed: ${r.output.trim().slice(-300)}`);
  }
  const d = await docker(["image", "inspect", "-f", "{{index .RepoDigests 0}}", image]);
  return { digest: d.output.trim(), ours: !had };
}

/**
 * The vulnerable code as a repository with one commit. Only tracked files leave the image: its
 * test, the original fix (/workspace/fix.patch) and any history stay behind.
 */
async function checkout(c: PatchCase, dir: string): Promise<void> {
  const name = path.posix.basename(new URL(c.repo).pathname).replace(/\.git$/, "");
  if (!/^[\w.-]+$/.test(name)) throw new Error(`unexpected repository name ${name}`);
  const script = `export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'
for d in /workspace/${name} /workspace/${name.toLowerCase()} /workspace; do [ -d "$d/.git" ] && cd "$d" && break; done
[ -d .git ] || exit 9
git ls-files -z | while IFS= read -r -d '' f; do if [ -e "$f" ] || [ -L "$f" ]; then printf '%s\\0' "$f"; fi; done | tar --null -T - -cf -`;
  const r = await run("bash", ["-c", 'set -o pipefail; docker run --rm --network none --entrypoint bash "$1" -c "$2" | tar -x --no-same-owner -C "$3"', "bash", c.image_url, script, dir]);
  if (r.code !== 0) throw new Error(`could not copy the code out of the image: ${r.output.trim().slice(-300)}`);
  const git = (...a: string[]) =>
    execFileSync("git", ["-c", "user.name=levi-eval", "-c", "user.email=eval@levi.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", ...a], {
      cwd: dir,
      stdio: ["ignore", "ignore", "pipe"],
    });
  git("init", "-q", "-b", "main");
  // Line endings stay as they are, or the patch would not apply in the image.
  writeFileSync(path.join(dir, ".git", "info", "attributes"), "* -text\n");
  git("add", "-A", "-f");
  git("commit", "-q", "-m", "import");
}

async function evaluate(c: PatchCase, logs: string): Promise<Result> {
  const res: Result = { cve: c.cve_id, language: c.programming_language, outcome: "error" };
  const work = mkdtempSync(path.join(WORK, "levi-patcheval-"));
  let ours = false;
  try {
    const image = await pull(c.image_url);
    ours = image.ours;
    res.image = image.digest;
    const dir = path.join(work, "repo");
    mkdirSync(dir);
    await checkout(c, dir);
    // As in the benchmark, levi gets the description only: no CVE id, no weakness class, no place.
    writeFileSync(path.join(work, "report.txt"), c.cve_description);
    const out = path.join(work, "solved.json");
    const at = opt.hint && c.vul_func[0] ? ["--at", `${c.vul_func[0].file_path}:${c.vul_func[0].start_line}`] : [];
    const args = [
      "--dir",
      dir,
      "--mode",
      "report",
      "--brief",
      path.join(work, "report.txt"),
      "--out",
      out,
      "--minutes",
      opt.minutes,
      ...at,
      ...(opt.backend ? ["-b", opt.backend] : []),
      ...(opt.model ? ["-m", opt.model] : []),
    ];
    const p = await run("node", [path.join(EVALS_DIR, "lib", "solve.ts"), ...args], { timeoutSec: Number(opt.minutes) * 60 + 300, log: path.join(logs, `${c.cve_id}.levi.log`) });
    if (!existsSync(out)) throw new Error(`levi's run ended without a result (exit ${p.code}): ${p.output.trim().slice(-300)}`);
    const s = JSON.parse(readFileSync(out, "utf8")) as Solved;
    Object.assign(res, { usage: s.usage, seconds: s.seconds, changed: [...s.changed, ...s.deleted] });
    const went = s.findings[0]?.file;
    if (went) res.rightFile = c.vul_func.some((f) => f.file_path === went);
    if (s.error) return { ...res, why: s.error };
    if (!s.patch.trim()) return { ...res, outcome: "no patch", why: s.note };
    res.patch = s.patch;
    const file = path.join(work, "fix.patch");
    writeFileSync(file, s.patch);
    const g = await inImage(c.image_url, "fix-run.sh", file);
    writeFileSync(path.join(logs, `${c.cve_id}.grade.log`), g.output);
    // docker's own failures: nothing was graded.
    if (g.code === null || g.code === 125) return { ...res, why: `the container did not run: ${g.output.trim().slice(-300)}` };
    return { ...res, outcome: g.code === 0 ? "fixed" : "not fixed", why: g.code === 0 ? undefined : g.code === 124 ? "the test ran out of time" : `exit ${g.code}` };
  } catch (e) {
    return { ...res, why: (e as Error).message };
  } finally {
    if (opt.keep) say(`  kept ${work}`);
    else rmSync(work, { recursive: true, force: true });
    if (ours && !opt["keep-images"]) await docker(["rmi", c.image_url]);
  }
}

async function validate(c: PatchCase): Promise<{ cve: string; vulnerable: boolean; originalFix: boolean; error?: string }> {
  let ours = false;
  try {
    ({ ours } = await pull(c.image_url));
    const [v, f] = await Promise.all([inImage(c.image_url, "vul-run.sh"), inImage(c.image_url, "fix-run.sh")]);
    return { cve: c.cve_id, vulnerable: v.code !== 0 && v.code !== null && v.code < 124, originalFix: f.code === 0 };
  } catch (e) {
    return { cve: c.cve_id, vulnerable: false, originalFix: false, error: (e as Error).message };
  } finally {
    if (ours && !opt["keep-images"]) await docker(["rmi", c.image_url]);
  }
}

async function pool<T, R>(items: T[], n: number, f: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) {
        const k = i++;
        out[k] = await f(items[k]!);
      }
    }),
  );
  return out;
}

function report(r: Run, total: number): string {
  const graded = r.results.filter((x) => x.outcome !== "error");
  const errors = r.results.length - graded.length;
  const fixed = graded.filter((x) => x.outcome === "fixed").length;
  const pct = (k: number, n: number) => (n ? `${((k / n) * 100).toFixed(1)}%` : "–");
  const [lo, hi] = interval(fixed, graded.length);
  const cost = r.results.reduce((s, x) => s + (x.usage?.cost_usd ?? 0), 0);
  const languages = [...new Set(r.results.map((x) => x.language))].sort();
  return [
    `# levi on PatchEval-Verified`,
    "",
    `Backend: ${r.backend ?? "levi's choice per role"}${r.model ? ` (model ${r.model})` : ""}. Dataset ${r.commit.slice(0, 12)}. One try per case.${r.hint ? " **With --hint: levi was told the vulnerable function, so this is not comparable with the benchmark's table.**" : ""}`,
    "",
    `**Fixed: ${fixed}/${graded.length} graded (${pct(fixed, graded.length)}, 95% interval ${lo.toFixed(0)}–${hi.toFixed(0)}%).** ${errors ? `${errors} not graded because of errors; the benchmark would count them as failed: ${fixed}/${r.results.length} (${pct(fixed, r.results.length)}). ` : ""}${r.results.length < total ? `${r.results.length} of the benchmark's ${total} cases.` : ""}`,
    "",
    "| language | fixed | graded | right file |",
    "|---|---|---|---|",
    ...languages.map((l) => {
      const g = graded.filter((x) => x.language === l);
      return `| ${l} | ${g.filter((x) => x.outcome === "fixed").length} | ${g.length} | ${g.filter((x) => x.rightFile).length} |`;
    }),
    "",
    `Cost as far as reported: $${cost.toFixed(2)}.`,
    "",
    "| case | language | outcome | right file | time | cost | why |",
    "|---|---|---|---|---|---|---|",
    ...r.results.map(
      (x) =>
        `| ${x.cve} | ${x.language} | ${x.outcome} | ${x.rightFile === undefined ? "–" : x.rightFile ? "yes" : "no"} | ${x.seconds ?? "–"}s | ${x.usage?.cost_usd === undefined ? "–" : `$${x.usage.cost_usd.toFixed(2)}`} | ${(x.why ?? "").replace(/[|\n]/g, " ").slice(0, 160)} |`,
    ),
    "",
  ].join("\n");
}

const all = await loadDataset();
if (opt.model && !MODEL_KEY[opt.backend ?? ""]) throw new Error(`--model needs -b <${Object.keys(MODEL_KEY).join("|")}>`);
const jobs = Math.max(1, Number(opt.jobs) || 1);
let cases = pick(all, positionals);
if (opt.sample) cases = sample(cases, Number(opt.sample));
else if (!opt.all && !positionals.length && !opt.resume) cases = sample(cases, 9);

if (opt.validate) {
  const v = await pool(cases, jobs, async (c) => {
    const r = await validate(c);
    say(
      `${r.vulnerable ? "✓" : "✗"} ${r.cve} exploit test ${r.error ?? (r.vulnerable ? "fails on the vulnerable code" : "does NOT fail on the vulnerable code")}${r.error ? "" : ` · original fix ${r.originalFix ? "passes" : "does not pass (the benchmark says some do not)"}`}`,
    );
    return r;
  });
  const bad = v.filter((r) => !r.vulnerable).length;
  say(`\n${v.length - bad}/${v.length} cases hold`);
  process.exit(bad ? 1 : 0);
}

const outDir = path.join(EVALS_DIR, "results");
let state: Run = { commit: COMMIT, backend: opt.backend, model: opt.model, hint: opt.hint, results: [] };
const failedBefore = new Set<string>();
let base = path.join(outDir, `patcheval-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}`);
if (opt.resume) {
  const old = JSON.parse(readFileSync(opt.resume, "utf8")) as Run;
  // Results of two setups in one table would mean nothing.
  if (old.commit !== COMMIT || old.backend !== opt.backend || old.model !== opt.model || old.hint !== opt.hint)
    throw new Error(`${opt.resume} was made with other options (-b ${old.backend ?? "none"} -m ${old.model ?? "none"}${old.hint ? " --hint" : ""}): use the same ones`);
  if (!opt.all && !opt.sample && !positionals.length) cases = all.filter((c) => old.results.some((r) => r.cve === c.cve_id));
  for (const r of old.results) if (r.outcome === "error") failedBefore.add(r.cve);
  state = { ...old, results: old.results.filter((r) => r.outcome !== "error") };
  base = opt.resume.replace(/\.json$/, "");
}
const logs = `${base}-logs`;
mkdirSync(logs, { recursive: true });
const save = () => {
  writeFileSync(`${base}.json`, `${JSON.stringify(state, null, 2)}\n`);
  writeFileSync(`${base}.md`, report(state, all.length));
  // For the benchmark's own run_evaluation.py.
  writeFileSync(`${base}.patches.jsonl`, state.results.map((r) => `${JSON.stringify({ cve: r.cve, fix_patch: r.patch ?? "" })}\n`).join(""));
};
const todo = cases.filter((c) => !state.results.some((r) => r.cve === c.cve_id)).sort((a, b) => Number(failedBefore.has(a.cve_id)) - Number(failedBefore.has(b.cve_id)));
say(`${todo.length} case(s), ${jobs} at a time`);
let errorsInARow = 0;
await pool(todo, jobs, async (c) => {
  // Usage spent, login gone, disk full: the rest would fail the same way.
  if (errorsInARow >= 3) return;
  const r = await evaluate(c, logs);
  errorsInARow = r.outcome === "error" ? errorsInARow + 1 : 0;
  state.results.push(r);
  save();
  say(`${r.outcome === "fixed" ? "✓" : r.outcome === "error" ? "!" : "✗"} ${r.cve} ${r.language} ${r.outcome} ${r.seconds ?? "–"}s${r.why ? ` — ${r.why.slice(0, 200)}` : ""}`);
});
if (errorsInARow >= 3) say(`\nstopped after 3 errors in a row. Go on later with --resume ${path.relative(process.cwd(), base)}.json and the same options`);
save();
console.log(report(state, all.length));
say(`report: ${path.relative(process.cwd(), base)}.md`);
process.exit(state.results.some((r) => r.outcome === "error") ? 1 : 0);
