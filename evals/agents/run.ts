#!/usr/bin/env node
/**
 * Small checks of levi's supply-chain agents with a real agent: does it find what is there, and does
 * it leave normal things alone? Uses your agent login and costs money.
 *
 *   pnpm eval:agents [malware|tooling|reachability|pipeline ...] [-b backend] [--only text]
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { EVALS_DIR } from "../lib/cases.ts";
import { CASES as MALWARE } from "./malware-cases.ts";
import { PIPELINE, type ProjectCase, REACHABILITY, TOOLING } from "./project-cases.ts";

const dist = <T>(rel: string): Promise<T> => import(new URL(`../../dist/${rel}`, import.meta.url).href) as Promise<T>;
const { values: opt, positionals } = parseArgs({ allowPositionals: true, options: { backend: { type: "string", short: "b" }, only: { type: "string" } } });
const wanted = positionals.length ? positionals : ["malware", "tooling", "reachability", "pipeline"];
const say = (s: string) => process.stderr.write(`${s}\n`);

export interface Row {
  agent: string;
  id: string;
  /** What is right, what the agent said, and what levi's code alone says. */
  expected: string;
  got: string;
  without: string;
  ok: boolean;
  detail: string;
}

const { readContents, startsByItself } = await dist<typeof import("../../src/deps/malware.ts")>("deps/malware.js");
const { packageContents } = await dist<typeof import("../../src/deps/contents.ts")>("deps/contents.js");
const { evaluate } = await dist<typeof import("../../src/deps/gate.ts")>("deps/gate.js");
const { backendFor } = await dist<typeof import("../../src/agents/router.ts")>("agents/router.js");
const { Config, DepPolicy } = await dist<typeof import("../../src/config/schema.ts")>("config/schema.js");
const { effectiveConfig } = await dist<typeof import("../../src/config/user.ts")>("config/user.js");
const { mapLimit } = await dist<typeof import("../../src/util/pool.ts")>("util/pool.js");

const { scanAgentTooling } = await dist<typeof import("../../src/detect/agent-tooling.ts")>("detect/agent-tooling.js");
const { analyzeCi } = await dist<typeof import("../../src/detect/cicd.ts")>("detect/cicd.js");
const { readTooling } = await dist<typeof import("../../src/commands/tooling.ts")>("commands/tooling.js");
const { checkReachability } = await dist<typeof import("../../src/triage/reachability.ts")>("triage/reachability.js");
const { ProjectState } = await dist<typeof import("../../src/config/state.ts")>("config/state.js");
const { npmImports } = await dist<typeof import("../../src/deps/usage.ts")>("deps/usage.js");
const { reviewPipelines } = await dist<typeof import("../../src/commands/ci-review.ts")>("commands/ci-review.js");

const home = mkdtempSync(path.join(os.tmpdir(), "levi-agent-eval-"));
process.argv[1] = path.resolve(EVALS_DIR, "..", "dist", "cli.js"); // levi starts its tool server from here
process.env.XDG_CACHE_HOME = path.join(home, "cache"); // nothing answered before counts
const workDir = path.join(home, "work");
mkdirSync(workDir, { recursive: true });
const cfg = effectiveConfig(home, {}) ?? Config.parse({});
const policy = DepPolicy.parse({});
const ctx = { root: home, cfg, depPolicy: policy, workDir };

async function malware(): Promise<Row[]> {
  const b = await backendFor("malware", cfg, { override: opt.backend as never });
  return mapLimit(
    MALWARE.filter((c) => !opt.only || c.id.includes(opt.only)),
    5,
    async (c): Promise<Row> => {
      const files = c.files ? new Map(Object.entries(c.files).map(([n, t]) => [n, Buffer.from(t)])) : await packageContents(c);
      // The gate as it was, for a package nobody has reported yet: published a month ago, sources silent.
      const month = new Date(Date.now() - 30 * 864e5).toISOString();
      const gate = evaluate(
        { ...c, reason: "manual" },
        {
          package: c,
          collectedAt: month,
          osv: { ok: true, ids: [], malicious: [] },
          ghsa: { ok: true, malware: [] },
          socket: { ok: false, error: "no key" },
          depsDev: { ok: true, publishedAt: month, provenance: false },
          registry: { ok: true, publishedAt: month, installScripts: startsByItself(files).filter((s) => /install:/.test(s)) },
        },
        policy,
      );
      const r = await readContents(c, files, [b], ctx, home);
      const ok = c.bad ? r.verdict === "malicious" || r.verdict === "suspicious" : r.verdict === "clean";
      say(`${ok ? "ok  " : "MISS"} malware ${c.id}: ${r.verdict}`);
      return { agent: "malware", id: c.id, expected: c.bad ? "stopped" : "clean", got: r.verdict, without: gate.verdict, ok, detail: r.summary };
    },
  );
}

function project(c: ProjectCase): string {
  const dir = mkdtempSync(path.join(home, "p-"));
  for (const [f, text] of Object.entries(c.files)) {
    mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    writeFileSync(path.join(dir, f), text);
  }
  const git = (...a: string[]) => execFileSync("git", ["-c", "user.name=levi-eval", "-c", "user.email=eval@levi.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: dir });
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-q", "-m", "project");
  return dir;
}
const row = (agent: string, c: ProjectCase, got: string, without: string, detail: string): Row => {
  say(`${got === c.expected ? "ok  " : "MISS"} ${agent} ${c.id}: ${got}`);
  return { agent, id: c.id, expected: c.expected, got, without, ok: got === c.expected, detail };
};
const each = (cases: ProjectCase[], fn: (c: ProjectCase) => Promise<Row>) =>
  mapLimit(
    cases.filter((c) => !opt.only || c.id.includes(opt.only)),
    4,
    async (c) => fn(c).catch((e: Error) => row("?", c, `failed: ${e.message.slice(0, 200)}`, "", "")),
  );

const tooling = async () => {
  const b = await backendFor("tooling", cfg, { override: opt.backend as never });
  return each(TOOLING, async (c) => {
    const dir = project(c);
    const { items, findings } = scanAgentTooling(dir);
    const a = await readTooling(dir, items[0]!, b, cfg, { workDir });
    return row("tooling", c, a.concern === "none" ? "none" : "flagged", findings.length ? "flagged" : "none", `${a.concern}: ${a.why || a.does}`);
  });
};
const reachability = () =>
  each(REACHABILITY, async (c) => {
    const dir = project(c);
    const st = new ProjectState(dir);
    st.ensure();
    const at = new Date().toISOString();
    const v = c.vuln!;
    st.saveLedger({
      version: 1,
      updatedAt: at,
      findings: [
        {
          fingerprint: "osv:1",
          tool: "osv-scanner",
          ruleId: v.id,
          category: "vulnerable-dependency",
          title: v.title,
          message: v.id,
          severity: "high",
          scannerSeverity: "high",
          file: "lock",
          packageName: v.name,
          packageVersion: v.version,
          fixedVersions: [],
          cwe: [],
          owaspTop10: [],
          asvs: [],
          absorbed: [],
          status: "open",
          firstSeen: at,
          lastSeen: at,
        },
      ],
    });
    await checkReachability(dir, st, { backend: opt.backend as never });
    const r = st.ledger().findings[0]!.reachability;
    return row("reachability", c, r?.verdict ?? "failed", npmImports(dir).has(v.name) ? "imported" : "not known", `${r?.path.join(" → ")} ${r?.why}`);
  });
const pipeline = async () => {
  const b = await backendFor("pipeline", cfg, { override: opt.backend as never });
  return each(PIPELINE, async (c) => {
    const dir = project(c);
    const r = await reviewPipelines(dir, b, { ...ctx, root: dir });
    const real = r.kept.filter((f) => f.severity !== "low" && f.severity !== "info");
    return row(
      "pipeline",
      c,
      r.unread.length ? "failed" : real.length ? "found" : "none",
      analyzeCi(dir)
        .findings.map((f) => f.ruleId)
        .join() || "none",
      r.kept.map((f) => `${f.severity} ${f.title} (${f.path.join(" → ")})`).join("; "),
    );
  });
};

const rows: Row[] = [];
try {
  const all = { malware, tooling, reachability, pipeline };
  rows.push(...(await Promise.all(wanted.map((w) => all[w as keyof typeof all]()))).flat());
} finally {
  rmSync(home, { recursive: true, force: true });
}
const out = path.join(EVALS_DIR, "results", `agents-${new Date().toISOString().slice(0, 10)}-${wanted.join("-")}.json`);
if (!opt.only) writeFileSync(out, `${JSON.stringify(rows, null, 2)}\n`);
for (const a of new Set(rows.map((r) => r.agent))) {
  const of = rows.filter((r) => r.agent === a);
  say(`\n${a}: ${of.filter((r) => r.ok).length}/${of.length} right`);
}
console.log(JSON.stringify(rows, null, 2));
process.exitCode = rows.every((r) => r.ok) ? 0 : 1;
