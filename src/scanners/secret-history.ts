import path from "node:path";
import { existsSync, readFileSync } from "node:fs";
import type { Finding } from "../config/schema.js";
import { run, which } from "../util/exec.js";
import { isGitRepo } from "../util/gitignore.js";
import { fingerprint } from "./normalize.js";

/** Its own tool name, so that an ordinary scan (which does not read history) never marks these fixed. */
export const HISTORY_TOOL = "gitleaks-history";

interface Leak {
  RuleID?: string;
  Description?: string;
  File?: string;
  Commit?: string;
  Date?: string;
}

const clean = (s: unknown, max: number) =>
  String(s ?? "")
    .replace(/[\u0000-\u001f\u007f`]/g, " ")
    .slice(0, max);

/**
 * Secrets in every commit, also those deleted since. The findings have no `file`: there is
 * nothing in the working tree to patch, and .gitignore must not hide a .env that was committed once.
 * Only the rule, path and commit are read from gitleaks' report, never the match.
 */
export async function runSecretHistory(root: string, out: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const fail = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await which("gitleaks"))) return fail("gitleaks not on PATH");
  if (!isGitRepo(root)) return fail("not a git repository");
  const file = path.join(out, "gitleaks-history.json");
  const common = ["--report-format", "json", "--report-path", file, "--redact", "--no-banner", "--exit-code", "0"];
  const opts = { cwd: root, timeoutMs: 30 * 60_000 };
  let r = await run("gitleaks", ["git", ".", ...common], opts);
  // Before 8.19 there is no `git` command; `detect` without --no-git reads the history.
  if (r.exitCode !== 0 && /unknown command/i.test(r.stderr)) r = await run("gitleaks", ["detect", "--source", ".", ...common], opts);
  if (r.exitCode !== 0) return fail(`gitleaks could not read the git history (exit ${r.exitCode})`);
  let leaks: Leak[];
  try {
    const j = existsSync(file) ? JSON.parse(readFileSync(file, "utf8").trim() || "null") : undefined;
    if (j !== null && !Array.isArray(j)) throw new Error("no report");
    leaks = j ?? [];
  } catch {
    return fail(`gitleaks gave no readable report on the git history (exit ${r.exitCode})`);
  }

  const seen = new Map<string, Finding>();
  for (const l of leaks) {
    const ruleId = clean(l.RuleID, 120) || "unknown";
    const where = clean(l.File, 300);
    const commit = /^[0-9a-f]{7,64}$/.test(l.Commit ?? "") ? l.Commit! : "unknown";
    const fp = fingerprint({ tool: HISTORY_TOOL, ruleId, snippet: `${commit}:${where}` });
    if (seen.has(fp)) continue;
    const date = /^\d{4}-\d{2}-\d{2}/.exec(l.Date ?? "")?.[0];
    seen.set(fp, {
      fingerprint: fp,
      tool: HISTORY_TOOL,
      ruleId,
      category: "CWE-798",
      title: `Secret in git history: ${where} @ ${commit.slice(0, 10)}`,
      message: `Possible secret (${ruleId}) in ${where}, commit ${commit.slice(0, 10)}${date ? ` of ${date}` : ""}. Everyone who can read the repository, and every clone and fork, has it. Revoke or rotate it: deleting the file, or rewriting the history, does not make it safe again. When that is done, accept this finding in .levi/suppressions.yaml.`,
      severity: "high",
      scannerSeverity: "high",
      fixedVersions: [],
      cwe: ["CWE-798"],
      owaspTop10: ["A07"],
      asvs: ["V13"],
      absorbed: [],
    });
  }
  const findings = [...seen.values()];
  const shallow = await run("git", ["rev-parse", "--is-shallow-repository"], { cwd: root, timeoutMs: 15_000 });
  if (shallow.stdout.trim() !== "false") return { findings, note: "this is a shallow clone, so older commits were not checked (git fetch --unshallow)", tools: [] };
  return { findings, tools: [HISTORY_TOOL] };
}
