import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { sandboxUnavailable } from "../agents/sandbox.js";
import type { Config } from "../config/schema.js";
import { boxed } from "../index/box.js";
import { run, which } from "../util/exec.js";
import { clip } from "../util/untrusted.js";

export interface TestRun {
  exitCode: number;
  timedOut: boolean;
  output: string;
  /** The argv that ran, for reports. */
  command: string[];
}

/**
 * The command that runs the given test files: fix.regressionTests.fileCommand
 * with {files} expanded, or the whole fix.testCommand. null when neither is set.
 */
export function testCommandFor(cfg: Config, files: string[]): { argv: string[]; scoped: boolean } | null {
  const fileCmd = cfg.fix.regressionTests.fileCommand;
  if (fileCmd?.length) {
    const argv = fileCmd.flatMap((a) => (a === "{files}" ? files : [a.replace("{files}", files.join(" "))]));
    return { argv, scoped: true };
  }
  const suite = cfg.fix.testCommand;
  return suite?.length ? { argv: suite, scoped: false } : null;
}

export type Builtin = "node" | "python";

/** Which language's own test runner fits, for a project without a test command. */
export function builtinFor(files: string[]): Builtin | null {
  if (!files.length) return null;
  if (files.every((f) => /\.[cm]?[jt]sx?$/i.test(f))) return "node";
  return files.every((f) => f.endsWith(".py")) ? "python" : null;
}

/** node_modules of the checkout a worktree belongs to: Node looks for packages in the directories above. */
function packagesAbove(cwd: string): string[] {
  for (let d = path.dirname(realpathSync(cwd)); ; d = path.dirname(d)) {
    if (existsSync(path.join(d, "node_modules"))) return [path.join(d, "node_modules")];
    if (existsSync(path.join(d, ".git")) || d === path.dirname(d)) return [];
  }
}

/**
 * Tests with the runner that comes with Node or Python. Nobody has approved running code of this
 * project, so it happens in a sandbox: without network and home directory, and the project read-only.
 */
async function runBuiltin(cwd: string, kind: Builtin, files: string[]): Promise<TestRun> {
  const program = kind === "node" ? process.execPath : await which("python3");
  if (!program) throw new Error("python3 is not installed");
  const args = kind === "node" ? ["--test", ...files.map((f) => `./${f}`)] : ["-B", "-m", "unittest", ...files.map((f) => `./${f}`)];
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-test-"));
  try {
    const r = await boxed(program, args, { dir, cwd, timeoutMs: 5 * 60_000, readOnly: true, allowRead: packagesAbove(cwd), env: { TMPDIR: dir, NO_COLOR: "1" } });
    return {
      exitCode: r.exitCode,
      timedOut: r.timedOut,
      output: clip(`${r.stdout}\n${r.stderr}`.trim(), 8_000),
      command: kind === "node" ? ["node", "--test", ...files] : ["python3", "-m", "unittest", ...files],
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Why the built-in runners cannot be used here; null when they can. */
export const builtinUnavailable = sandboxUnavailable;

export async function runTests(cwd: string, cfg: Config, files: string[]): Promise<TestRun | null> {
  const cmd = testCommandFor(cfg, files);
  if (!cmd) {
    const kind = builtinFor(files);
    return kind && !(await builtinUnavailable()) ? runBuiltin(cwd, kind, files) : null;
  }
  const [bin, ...args] = cmd.argv;
  const r = await run(bin!, args, { cwd, timeoutMs: 20 * 60_000 });
  return {
    exitCode: r.exitCode,
    timedOut: r.timedOut,
    output: clip(`${r.stdout}\n${r.stderr}`.trim(), 8_000),
    command: cmd.argv,
  };
}
