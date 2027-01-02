import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import type { LedgerEntry } from "../config/schema.js";
import type { AgentResult, Backend } from "../agents/backend.js";
import type { Told } from "../agents/outcomes.js";
import { tag } from "../agents/parse.js";
import { testPrompt, testSystem } from "../agents/prompts.js";
import { changedFiles } from "../git/worktree.js";
import type { ToolContext } from "../tools/registry.js";
import { strippedEnv } from "../util/exec.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import { log } from "../util/log.js";
import { failedForWrongReason, isTestPath } from "./paths.js";
import { builtinFor, builtinUnavailable, runTests, testCommandFor, type TestRun } from "./run.js";

export type RegressionTestStatus = "verified" | "unverified" | "not_testable" | "skipped";

export interface RegressionTestResult {
  status: RegressionTestStatus;
  /** Test files kept in the worktree (only when verified). */
  files: string[];
  detail: string;
  /** What the test asserts, from the test writer. */
  asserts?: string;
  /** What runs it, for a person. */
  command?: string;
  attempts: number;
}

/** File contents keyed by repo-relative path; null = file absent. */
export type Snapshot = Map<string, Buffer | null>;

export function readWorking(cwd: string, files: string[]): Snapshot {
  const snap: Snapshot = new Map();
  for (const f of files) {
    const abs = path.join(cwd, f);
    snap.set(f, existsSync(abs) ? readFileSync(abs) : null);
  }
  return snap;
}

export function readHead(cwd: string, files: string[]): Snapshot {
  const snap: Snapshot = new Map();
  for (const f of files) {
    try {
      snap.set(f, execFileSync("git", ["show", `HEAD:${f}`], { cwd, env: strippedEnv(), maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }));
    } catch {
      snap.set(f, null);
    }
  }
  return snap;
}

export function writeSnapshot(cwd: string, snap: Snapshot): void {
  for (const [f, content] of snap) {
    const abs = confineWrite(cwd, f);
    if (content === null) rmSync(abs, { force: true });
    else {
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileNoFollow(abs, content);
    }
  }
}

export function sameAs(cwd: string, snap: Snapshot): boolean {
  for (const [f, content] of readWorking(cwd, [...snap.keys()])) {
    const want = snap.get(f) ?? null;
    if (content === null || want === null ? content !== want : !content.equals(want)) return false;
  }
  return true;
}

/** Undoes every change in the worktree that is not in `keep`, and puts `keep` back as it was. */
export async function removeExtras(cwd: string, keep: Snapshot): Promise<void> {
  const extra = (await changedFiles(cwd)).filter((x) => !keep.has(x));
  writeSnapshot(cwd, readHead(cwd, extra));
  if (extra.length) execFileSync("git", ["reset", "-q", "--", ...extra], { cwd, env: strippedEnv(), stdio: "ignore" });
  writeSnapshot(cwd, keep);
}

const tail = (r: TestRun, n = 2_500) => r.output.slice(-n);

/**
 * Proof that a patch fixes what it claims to: a separate agent writes a
 * regression test (test files only), then the orchestrator runs it
 *   1. with the patch      -> must pass
 *   2. with the patch reverted -> must fail, and not by failing to load
 * and puts the patch back. Only a test that passes both checks is kept.
 *
 * Expects the worktree to hold exactly the fix agent's changes (`fixFiles`).
 * Leaves it holding those changes plus, when verified, the test files.
 */
export async function writeRegressionTest(
  f: LedgerEntry,
  env: {
    backend: Backend;
    /** Takes over after the first attempt. */
    stronger?: Backend;
    /** Hears what each attempt came to. */
    tell?: (t: Told) => void;
    ctx: ToolContext;
    stateRoot: string;
    fixFiles: string[];
    diff: string;
    hint?: string;
    /** The full test command passed on HEAD (required when there is no fileCommand). */
    suiteGreenOnHead: boolean;
  },
): Promise<RegressionTestResult> {
  const { ctx, fixFiles } = env;
  const cfg = ctx.cfg;
  const cwd = ctx.root;
  const opts = cfg.fix.regressionTests;
  const result = (status: RegressionTestStatus, detail: string, attempts = 0, extra: Partial<RegressionTestResult> = {}): RegressionTestResult => ({
    status,
    files: [],
    detail,
    attempts,
    ...extra,
  });

  if (!opts.enabled) return result("skipped", "regression tests disabled");
  const cmd = testCommandFor(cfg, ["<file>"]);
  const own = cmd ? null : builtinFor([f.file ?? ""]);
  if (!cmd) {
    if (!own) return result("skipped", "no test command (set fix.testCommand or fix.regressionTests.fileCommand)");
    const why = await builtinUnavailable();
    if (why) return result("skipped", `the project has no test command, and without one levi runs tests only in a sandbox (${why})`);
  }
  if (cmd && !cmd.scoped && !env.suiteGreenOnHead) {
    return result("skipped", "the test suite already fails on HEAD; set fix.regressionTests.fileCommand to run single test files");
  }

  const fixed = readWorking(cwd, fixFiles);
  const vulnerable = readHead(cwd, fixFiles);
  let feedback: string | undefined;
  let lastDetail = "";
  let written: string[] = [];

  // Remove whatever the test agent left behind (never the fix).
  const cleanup = () => removeExtras(cwd, fixed);

  for (let attempt = 0; attempt <= opts.retries; attempt++) {
    const backend = attempt > 0 && env.stronger ? env.stronger : env.backend;
    // A light model that gives up is not the last word, as long as there is an attempt left.
    const goOn = attempt === 0 && !!env.stronger && opts.retries > 0;
    const tell = (result: Told["result"], check?: Told["check"]) => env.tell?.({ role: "test", attempt: attempt + 1, result, check, run });
    let run: AgentResult | undefined;
    try {
      run = await backend.run({
        role: "test",
        system: testSystem(true, own),
        prompt: testPrompt(f, env.diff, env.hint, feedback),
        ctx,
        stateRoot: env.stateRoot,
        label: `regression test ${f.fingerprint.slice(0, 16)} attempt ${attempt + 1}`,
      });
    } catch (e) {
      await cleanup();
      tell("error", "agent-error");
      if (goOn) continue;
      return result("unverified", `test writer failed: ${(e as Error).message}`, attempt + 1);
    }
    const { text } = run;
    const status = (tag(text, "status") ?? "").toLowerCase();
    const asserts = tag(text, "asserts");

    // Scope: the code under test must be exactly as the fix left it; only test files may be new.
    if (!sameAs(cwd, fixed)) {
      writeSnapshot(cwd, fixed);
      feedback = "You changed the patched source files. Only add or edit test files.";
      lastDetail = "test writer modified the patch";
      tell("rejected", "scope");
      await cleanup();
      continue;
    }
    const changed = (await changedFiles(cwd)).filter((x) => !fixFiles.includes(x));
    const outside = changed.filter((x) => !isTestPath(x));
    written = changed.filter((x) => isTestPath(x));
    if (status.startsWith("not_testable") && written.length === 0) {
      await cleanup();
      tell("not_testable");
      if (goOn) {
        feedback = "An earlier attempt gave up on writing a test. Try again.";
        lastDetail = "test writer: not testable";
        continue;
      }
      return result("not_testable", tag(text, "asserts") ?? "test writer: not testable", attempt + 1);
    }
    if (outside.length) {
      feedback = `You changed non-test files (${outside.join(", ")}). Only add or edit test files.`;
      tell("rejected", "scope");
      lastDetail = `test writer touched non-test files: ${outside.join(", ")}`;
      await cleanup();
      continue;
    }
    if (written.length === 0) {
      feedback = "You did not write a test file. Use write_test_file.";
      tell("rejected", "no-change");
      lastDetail = "no test file written";
      await cleanup();
      continue;
    }

    // 1. With the patch: must pass.
    const withFix = await runTests(cwd, cfg, written);
    if (!withFix || withFix.timedOut || withFix.exitCode !== 0) {
      feedback = `Your test does not pass with the patch applied (${withFix?.timedOut ? "timed out" : `exit ${withFix?.exitCode}`}). Output:\n${withFix ? tail(withFix) : ""}`;
      tell("rejected", "with-patch");
      lastDetail = "test fails with the patch applied";
      await cleanup();
      continue;
    }

    // 2. With the patch reverted: must fail, for the right reason.
    let withoutFix: TestRun | null;
    try {
      writeSnapshot(cwd, vulnerable);
      withoutFix = await runTests(cwd, cfg, written);
    } finally {
      writeSnapshot(cwd, fixed);
    }
    if (!withoutFix || withoutFix.timedOut) {
      feedback = "Your test timed out on the unpatched code. Keep it fast and isolated (stub sinks, no network).";
      tell("rejected", "without-patch");
      lastDetail = "test timed out on the unpatched code";
      await cleanup();
      continue;
    }
    if (withoutFix.exitCode === 0) {
      feedback = `Your test also PASSES on the vulnerable (unpatched) code, so it does not detect the bug. Use an input that reaches the vulnerable sink and assert that it must not. Output on unpatched code:\n${tail(withoutFix, 1_500)}`;
      tell("rejected", "without-patch");
      lastDetail = "test passes on the vulnerable code (does not detect the bug)";
      await cleanup();
      continue;
    }
    const wrong = failedForWrongReason(withoutFix.output);
    if (wrong) {
      feedback = `On the unpatched code your test fails to load/compile ("${wrong}"), not on an assertion. Call only code that existed before the patch. Output:\n${tail(withoutFix, 1_500)}`;
      tell("rejected", "without-patch");
      lastDetail = `test fails on the unpatched code only because it cannot load ("${wrong}")`;
      await cleanup();
      continue;
    }

    tell("accepted");
    log.debug(`regression test verified for ${f.fingerprint}: ${written.join(", ")}`);
    return {
      status: "verified",
      files: written,
      detail: `fails on the unpatched code (exit ${withoutFix.exitCode}), passes with the patch — ${withFix.command.join(" ")}`,
      asserts,
      command: withFix.command.join(" "),
      attempts: attempt + 1,
    };
  }

  return result("unverified", lastDetail || "no verified test", opts.retries + 1);
}
