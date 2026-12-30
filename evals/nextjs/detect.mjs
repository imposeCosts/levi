#!/usr/bin/env node
/**
 * Detection: both tools read the same unpatched sources and are told of no vulnerability.
 *   node detect.mjs levi <round>       runs levi's scan (its agents read all files) and scores it
 *   node detect.mjs 0security <round>  scores the report of 0security's scan
 * A case counts as found when a finding is in the right file, near a line of the maintainers' fix or the
 * known line, AND a person agrees that it describes the bug: `near` lists the candidates to read.
 */
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const here = import.meta.dirname;
const work = path.resolve(here, "../.cache/nextjs");
const cases = JSON.parse(readFileSync(path.join(here, "cases.json"), "utf8"));
const [tool, round = "1"] = process.argv.slice(2);
if (!["levi", "0security"].includes(tool)) throw new Error("usage: node detect.mjs <levi|0security> <round>");
const NEAR = 60;
// A copy of the build (dist, package.json, VERSION, rules), so that work on levi does not change it during a run.
const frozen = path.join(work, "levi/dist/cli.js");
const cli = existsSync(frozen) ? frozen : path.resolve(here, "../../dist/cli.js");

let findings;
let run = {};
if (tool === "levi") {
  const dir = path.join(work, "runs", `scan-${round}`, "next");
  rmSync(path.dirname(dir), { recursive: true, force: true });
  cpSync(path.join(work, "scan-levi"), dir, { recursive: true });
  const t0 = Date.now();
  // Again while files are unread: the model may have been away. levi remembers what it has read.
  let r;
  let log = "";
  const usage = [];
  for (let i = 0; i < 4; i++) {
    r = spawnSync("node", [cli, "scan", "--read-all", "--min-severity", "low"], { cwd: dir, encoding: "utf8", timeout: 4 * 3600_000, maxBuffer: 1 << 28, env: { ...process.env, NO_COLOR: "1" } });
    log += `${r.stdout}\n${r.stderr}\n`;
    usage.push(/Σ tokens:.*/.exec(r.stderr)?.[0]);
    if (!/not read yet/.test(r.stderr)) break;
  }
  writeFileSync(path.join(work, "res", `levi-scan-${round}.log`), log);
  run = { exit: r.status, seconds: Math.round((Date.now() - t0) / 1000), coverage: [...log.matchAll(/agents read .*/g)].map((m) => m[0]), usage };
  const ledger = [".levi/private/findings.json", ".levi/findings.json"].map((f) => path.join(dir, f)).find(existsSync);
  findings = ledger ? JSON.parse(readFileSync(ledger, "utf8")).findings.map((f) => ({ file: f.file, line: f.line, title: f.title, status: f.status, tool: f.tool })) : [];
} else {
  const files = ["-r3", "-r2", "-r1", ""].map((x) => path.join(work, "res", `0sec-${round}${x}.json`)).filter(existsSync);
  if (!files.length) throw new Error("no report of 0security: run its scan first");
  const d = JSON.parse(readFileSync(files[0], "utf8"));
  run = { report: path.basename(files[0]), partial: d.partial, status: d.status, coverage: d.coverage, usage: d.usage };
  findings = (d.findings ?? []).map((f) => ({ file: f.file ?? f.path ?? f.location?.file, line: f.line ?? f.startLine ?? f.location?.line, title: f.title, status: f.status, tool: "0security" }));
}

const hits = cases.map((c) => {
  const lines = [
    c.line,
    ...readFileSync(path.join(here, "fixes", `${c.cve}.patch`), "utf8")
      .split("\n")
      .flatMap((l) => (/^@@ -(\d+)/.exec(l) ? [Number(/^@@ -(\d+)/.exec(l)[1])] : [])),
  ];
  const inFile = findings.filter((f) => f.file?.endsWith(`/${c.file}`));
  return { cve: c.cve, near: inFile.filter((f) => f.line && lines.some((l) => Math.abs(l - f.line) <= NEAR)), elsewhereInFile: inFile.length };
});
const out = { tool, round, ...run, reported: findings.length, open: findings.filter((f) => !["false_positive", "fixed"].includes(f.status)).length, hits };
writeFileSync(path.join(work, "res", `detect-${tool}-${round}.json`), JSON.stringify(out, null, 1));
console.log(JSON.stringify(out, null, 1));
