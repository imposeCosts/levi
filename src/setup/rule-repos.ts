import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadUserConfigRaw } from "../config/user.js";
import { run } from "../util/exec.js";

/** Checkouts with opengrep or Semgrep rules that your own settings name (`scanners.rules`). Not those of a project. */
export async function ruleRepos(): Promise<string[]> {
  const rules = (loadUserConfigRaw().scanners as { rules?: unknown } | undefined)?.rules;
  const out = new Set<string>();
  for (const r of Array.isArray(rules) ? rules : []) {
    const at = typeof r === "string" ? r.replace(/^~(?=\/|$)/, os.homedir()) : "";
    if (!path.isAbsolute(at) || !existsSync(at)) continue;
    const g = await run("git", ["rev-parse", "--show-toplevel"], { cwd: existsSync(path.join(at, ".")) ? at : path.dirname(at), timeoutMs: 30_000 });
    if (g.exitCode === 0 && g.stdout.trim()) out.add(g.stdout.trim());
  }
  return [...out];
}

/** Fast-forward only, and without the checkout's hooks. True: something new came. */
export async function pullRules(dir: string): Promise<boolean> {
  const git = async (...args: string[]) => {
    const r = await run("git", ["-c", "core.hooksPath=/dev/null", ...args], { cwd: dir, timeoutMs: 5 * 60_000 });
    if (r.exitCode !== 0) throw new Error(`rules in ${dir}: git ${args[0]} failed: ${r.stderr.trim().slice(-200)}`);
    return r.stdout.trim();
  };
  const before = await git("rev-parse", "HEAD");
  await git("pull", "--ff-only", "-q");
  return (await git("rev-parse", "HEAD")) !== before;
}
