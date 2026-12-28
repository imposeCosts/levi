import { readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";

/** GitHub's workflow dependency lockfile: https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles */
export const ACTIONS_LOCK = ".github/workflows/actions.lock";

const COMMIT = /^(sha1-)?[0-9a-f]{40}$|^sha256-[0-9a-f]{64}$/;

/**
 * Per workflow file, the `owner/repo@ref` references the lockfile pins to a commit. Only what is
 * recorded with a real commit counts; an unreadable lockfile pins nothing.
 */
export function parseActionsLock(text: string): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  let y: { workflows?: Record<string, unknown>; dependencies?: Record<string, { commit?: unknown } | null> };
  try {
    y = YAML.parse(text) ?? {};
  } catch {
    return out;
  }
  for (const [file, refs] of Object.entries(y.workflows ?? {})) {
    if (!Array.isArray(refs)) continue;
    out.set(file, new Set(refs.filter((r): r is string => typeof r === "string" && COMMIT.test(String(y.dependencies?.[r]?.commit ?? "")))));
  }
  return out;
}

export function readActionsLock(root: string): Map<string, Set<string>> {
  try {
    return parseActionsLock(readFileSync(path.join(root, ACTIONS_LOCK), "utf8"));
  } catch {
    return new Map();
  }
}

/** Is this `uses:` value pinned by the lockfile? Reusable workflow calls never are. */
export function isLocked(locked: Set<string> | undefined, uses: string): boolean {
  if (!locked || /\.ya?ml@/.test(uses)) return false;
  // An action in a subdirectory (owner/repo/path@ref) may be recorded by its repository.
  const m = /^([^/@]+\/[^/@]+)(\/[^@]*)?@(.+)$/.exec(uses);
  return locked.has(uses) || (!!m && locked.has(`${m[1]}@${m[3]}`));
}
