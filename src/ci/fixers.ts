import { isLocked } from "../detect/actions-lock.js";
import { run } from "../util/exec.js";

/**
 * Deterministic fixes for GitHub Actions findings. They edit the workflow text line by line
 * (no YAML round-trip), so comments and layout stay as they were and the diff is small.
 */

export type CiFix = "pin-actions" | "default-permissions" | "persist-credentials";

/** Which fixer handles a finding (levi's own rules and zizmor's). */
export function ciFixFor(ruleId: string): CiFix | null {
  if (ruleId.startsWith("agents.")) return null;
  // An image digest is not a commit: the action pinner cannot help.
  if (/image/.test(ruleId)) return null;
  if (/unpinned/.test(ruleId)) return "pin-actions";
  // zizmor's excessive-permissions includes "no permissions block": the default then applies.
  if (/default-permissions|excessive-permissions/.test(ruleId)) return "default-permissions";
  if (/persist-credentials|artipacked/.test(ruleId)) return "persist-credentials";
  return null;
}

/** Whether levi can fix this finding in a GitHub workflow without an agent. */
export const isWorkflowFix = (f: { file?: string; ruleId: string }): boolean => !!f.file?.startsWith(".github/workflows/") && ciFixFor(f.ruleId) !== null;

const SHA = /^[0-9a-f]{40}$/;
const USES = /^(\s*(?:-\s+)?uses:\s*)(['"]?)([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)@([^\s'"#]+)\2([ \t]*#.*)?$/;

export type Resolver = (repo: string, ref: string) => Promise<string | null>;

/**
 * Pin every `uses: owner/repo@ref` to the commit the ref points at now, keeping the ref as a comment.
 * What GitHub's actions.lock already pins stays as it is: changing it would no longer match the lockfile.
 */
export async function pinActions(text: string, resolve: Resolver, locked?: Set<string>): Promise<{ text: string; pinned: string[]; unresolved: string[] }> {
  const pinned: string[] = [];
  const unresolved: string[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = USES.exec(lines[i]!);
    if (!m) continue;
    const [, head, quote, action, ref] = m;
    if (SHA.test(ref!) || action!.startsWith("./") || action!.startsWith("docker:") || isLocked(locked, `${action}@${ref}`)) continue;
    const repo = action!.split("/").slice(0, 2).join("/");
    const sha = await resolve(repo, ref!);
    if (!sha) {
      unresolved.push(`${action}@${ref}`);
      continue;
    }
    lines[i] = `${head}${quote}${action}@${sha}${quote} # ${ref}`;
    pinned.push(`${action}@${ref}`);
  }
  return { text: lines.join("\n"), pinned, unresolved };
}

/** Resolve a tag or branch on GitHub with `git ls-remote` (no token needed for public repos). */
export const gitHubResolver: Resolver = async (repo, ref) => {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !/^[\w./-]+$/.test(ref)) return null;
  const r = await run("git", ["ls-remote", `https://github.com/${repo}.git`, `refs/tags/${ref}`, `refs/tags/${ref}^{}`, `refs/heads/${ref}`], { timeoutMs: 30_000 });
  if (r.exitCode !== 0) return null;
  const rows = r.stdout
    .trim()
    .split("\n")
    .map((l) => l.split("\t"))
    .filter((x) => x.length === 2 && SHA.test(x[0]!));
  // An annotated tag's peeled commit (^{}) wins over the tag object itself.
  const pick = rows.find((x) => x[1] === `refs/tags/${ref}^{}`) ?? rows.find((x) => x[1] === `refs/tags/${ref}`) ?? rows.find((x) => x[1] === `refs/heads/${ref}`);
  return pick?.[0] ?? null;
};

/** Add a least-privilege top-level `permissions:` block when the workflow has none. */
export function addDefaultPermissions(text: string): { text: string; changed: boolean } {
  if (/^permissions\s*:/m.test(text)) return { text, changed: false };
  const lines = text.split("\n");
  const jobs = lines.findIndex((l) => /^jobs\s*:/.test(l));
  if (jobs < 0) return { text, changed: false };
  lines.splice(jobs, 0, "# Least privilege by default (added by levi): widen per job where a job needs more.", "permissions:", "  contents: read", "");
  return { text: lines.join("\n"), changed: true };
}

const PUSHES = /\bgit\s+push\b|create-pull-request|git-auto-commit|EndBug\/add-and-commit|ad-m\/github-push-action|semantic-release|changesets\/action/;

/**
 * Set `persist-credentials: false` on every actions/checkout step. Skipped for workflows that
 * push with the checkout token, where it would break the push.
 */
export function disablePersistCredentials(text: string): { text: string; changed: number; skipped?: string } {
  if (PUSHES.test(text)) return { text, changed: 0, skipped: "the workflow pushes to the repository, which needs the persisted token" };
  const lines = text.split("\n");
  let changed = 0;
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(-\s+)?uses:\s*['"]?actions\/checkout@/.exec(lines[i]!);
    if (!m) continue;
    const col = m[1]!.length + (m[2]?.length ?? 0); // column of the step's keys
    // The step's lines: deeper than the dash, until the next item or a shallower key.
    let end = i + 1;
    while (end < lines.length) {
      const l = lines[end]!;
      if (l.trim() === "" || l.trim().startsWith("#")) {
        end++;
        continue;
      }
      const ind = l.length - l.trimStart().length;
      if (ind < col || (ind === col - 2 && l.trimStart().startsWith("-"))) break;
      end++;
    }
    const step = lines.slice(i, end);
    if (step.some((l) => /persist-credentials\s*:/.test(l))) continue;
    const w = step.findIndex((l) => new RegExp(`^\\s{${col}}with\\s*:\\s*$`).test(l));
    if (w >= 0) {
      lines.splice(i + w + 1, 0, `${" ".repeat(col + 2)}persist-credentials: false`);
    } else if (step.some((l) => new RegExp(`^\\s{${col}}with\\s*:`).test(l))) {
      continue; // inline `with: {…}`: leave it to a person
    } else {
      lines.splice(i + 1, 0, `${" ".repeat(col)}with:`, `${" ".repeat(col + 2)}persist-credentials: false`);
    }
    changed++;
  }
  return { text: lines.join("\n"), changed };
}
