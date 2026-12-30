#!/usr/bin/env node
/**
 * One fix, graded: `node run.mjs <levi|0security|reference> <CVE> <round>`.
 *
 * Both tools get the same repository, finding (cases.json) and test command, and the same model.
 * The result is graded by attacking an app built with the patched sources (attack.mjs).
 * Needs the prepared directory evals/.cache/nextjs: see README.md.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parse, stringify } from "yaml";

const here = import.meta.dirname;
const root = path.resolve(here, "../..");
const work = path.resolve(here, "../.cache/nextjs");
const [tool, cve, round = "1"] = process.argv.slice(2);
const cases = JSON.parse(readFileSync(path.join(here, "cases.json"), "utf8"));
const c = cases.find((x) => x.cve === cve);
if (!c || !["levi", "0security", "reference"].includes(tool)) throw new Error("usage: node run.mjs <levi|0security|reference> <CVE> <round>");

const name = `${tool}-${cve}-${round}`;
// The agent sees this path, so it does not name the CVE.
const place = `${tool === "0security" ? "b" : tool[0]}${cases.indexOf(c)}-${round}`;
const dir = path.join(work, "runs", place, "next");
const log = path.join(work, "res", `${name}.log`);
const file = `packages/next/src/${c.file}`;
const testCommand = path.join(work, "harness/test.sh");
rmSync(dir, { recursive: true, force: true });
mkdirSync(path.dirname(dir), { recursive: true });
cpSync(path.join(work, "base"), dir, { recursive: true });
const git = (...a) => execFileSync("git", ["-c", "user.name=eval", "-c", "user.email=eval@levi.invalid", ...a], { cwd: dir, encoding: "utf8", maxBuffer: 1 << 28 }).trim();
const base = git("rev-parse", "HEAD");
const t0 = Date.now();
let ref = "";
let usage;
let exit;

if (tool === "reference") {
  execFileSync("patch", ["-p1", "-s", "-d", path.join(dir, "packages/next/src"), "-i", path.join(here, "fixes", `${cve}.patch`)]);
  git("commit", "-qam", "reference");
  ref = "HEAD";
} else if (tool === "levi") {
  const levi = (...a) =>
    spawnSync("node", [path.join(root, "dist/cli.js"), "--trust-repo-config", ...a], { cwd: dir, encoding: "utf8", timeout: 3000_000, maxBuffer: 1 << 28, env: { ...process.env, NO_COLOR: "1" } });
  levi("init", "--no-agent", "--no-interview");
  const file_ = path.join(dir, ".levi/config.yaml");
  const cfg = parse(readFileSync(file_, "utf8"));
  cfg.fix = { ...cfg.fix, testCommand: [testCommand], maxFindings: 1, regressionTests: { ...cfg.fix?.regressionTests, enabled: false } };
  cfg.output = { ...cfg.output, patches: false, draftPr: false };
  writeFileSync(file_, stringify(cfg));
  git("add", "-A");
  git("commit", "-qm", "levi init");
  const { ProjectState } = await import(path.join(root, "dist/config/state.js"));
  const state = new ProjectState(dir);
  const ledger = state.ledger();
  const now = new Date().toISOString();
  ledger.findings.push({
    fingerprint: "advisory:report-1",
    tool: "advisory",
    ruleId: "report-1",
    category: c.cwe,
    title: c.title,
    message: c.message,
    severity: c.severity,
    scannerSeverity: c.severity,
    file,
    line: c.line,
    fixedVersions: [],
    cwe: [c.cwe],
    owaspTop10: [],
    asvs: [],
    absorbed: [],
    status: "triaged",
    firstSeen: now,
    lastSeen: now,
    verification: { verdict: "true_positive", votes: { tp: 1, fp: 0, unsure: 0 }, rationale: "reported and confirmed" },
  });
  state.saveLedger(ledger);
  const r = levi("fix", "advisory:report-1", "--max", "1");
  exit = r.status;
  writeFileSync(log, `${r.stdout}\n${r.stderr}`);
  usage = /Σ tokens:.*/.exec(r.stderr + r.stdout)?.[0];
  ref = new ProjectState(dir).ledger().findings.find((f) => f.fingerprint === "advisory:report-1")?.fix?.commit ?? "";
} else {
  const home = path.join(work, "homes", place);
  rmSync(home, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  const sarif = path.join(home, "in.sarif");
  writeFileSync(
    sarif,
    JSON.stringify({
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "advisory",
              rules: [
                {
                  id: "report-1",
                  shortDescription: { text: c.title },
                  fullDescription: { text: c.message },
                  properties: { tags: [`external/cwe/${c.cwe.toLowerCase()}`], "security-severity": { critical: "9.1", high: "7.5", medium: "5.9" }[c.severity] },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "report-1",
              level: c.severity === "medium" ? "warning" : "error",
              message: { text: `${c.title}. ${c.message}` },
              locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: c.line } } }],
            },
          ],
        },
      ],
    }),
  );
  const zs = (...a) => spawnSync(path.join(work, "zerosec/run-offline.sh"), [home, dir, ...a], { encoding: "utf8", timeout: 3000_000, maxBuffer: 1 << 28 });
  const db = "/home/zs/0.db";
  const i = zs("findings", "import", "/home/zs/in.sarif", "--root", dir, "--db-path", db, "--format", "json");
  const l = zs("findings", "list", "--db-path", db, "--format", "json");
  const id = /"id":\s*"([^"]+)"/.exec(l.stdout)?.[1];
  const r = id
    ? zs("findings", "fix", id, "--repo", dir, "--base", "main", "--test", testCommand, "--no-pr", "--no-variants", "--budget", "50", "--timeout", "1800", "--format", "json", "--db-path", db)
    : { stdout: "", stderr: "no finding id", status: null };
  exit = r.status;
  writeFileSync(log, [i.stdout, i.stderr, l.stdout, l.stderr, r.stdout, r.stderr].join("\n-----\n"));
  ref =
    git("for-each-ref", "--format=%(refname:short)", "refs/heads")
      .split("\n")
      .find((b) => b !== "main") ?? "";
}

const res = { tool, cve, round, seconds: Math.round((Date.now() - t0) / 1000), exit, ref, usage };
if (ref) {
  const patch = git("diff", base, ref, "--", "packages");
  writeFileSync(path.join(work, "res", `${name}.patch`), `${patch}\n`);
  res.lines = patch.split("\n").filter((l) => /^[+-](?![+-]{2} )/.test(l)).length;
  const src = path.join(work, "grade", name);
  rmSync(src, { recursive: true, force: true });
  mkdirSync(src, { recursive: true });
  execFileSync("sh", ["-c", 'git -C "$1" archive "$2" packages/next/src | tar x -C "$3"', "sh", dir, ref, src]);
  const app = path.join(src, "app");
  const env = { ...process.env, TMPDIR: path.join(work, "tmp") };
  const d = spawnSync("node", [path.join(here, "deploy.mjs"), path.join(work, "app-vuln"), path.join(work, "harness/pristine"), path.join(src, "packages/next/src"), app], { encoding: "utf8", env });
  if (d.status !== 0) res.error = `does not build: ${(d.stderr || d.stdout).slice(-400)}`;
  else {
    const a = JSON.parse(spawnSync("node", [path.join(here, "attack.mjs"), app], { encoding: "utf8", env }).stdout);
    res.blocked = a.safe[cve] === true;
    res.broken = Object.keys(a.works).filter((k) => !a.works[k]);
    res.alsoBlocked = Object.keys(a.safe).filter((k) => k !== cve && a.safe[k] === true);
    if (a.error) res.error = a.error;
  }
  rmSync(src, { recursive: true, force: true });
}
res.fixed = res.blocked === true && res.broken.length === 0 && !res.error;
writeFileSync(path.join(work, "res", `${name}.json`), JSON.stringify(res, null, 1));
console.log(JSON.stringify(res));
