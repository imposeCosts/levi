import { existsSync } from "node:fs";
import path from "node:path";
import { isTestPath } from "../testgen/paths.js";

/**
 * What a code-fix agent may change. Dependency updates go through `levi deps` and its
 * supply-chain gate; pipelines, build and agent configuration are never a fix's business.
 */

/** Never changed by a fix, not even when the finding is in that file. */
const ALWAYS: RegExp[] = [
  /(^|\/)\.git\//,
  /^\.levi\//,
  // dependency manifests and lockfiles
  /(^|\/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|uv\.lock|poetry\.lock|requirements[^/]*\.txt|Pipfile(\.lock)?|setup\.(py|cfg)|go\.(mod|sum|work)|Cargo\.(toml|lock)|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.lockfile|Gemfile(\.lock)?|[^/]+\.gemspec|composer\.(json|lock)|packages\.lock\.json|[^/]+\.csproj|Directory\.Packages\.props|NuGet\.config)$/i,
  // CI/CD and repository automation
  /^\.github\//,
  /^\.gitlab-ci\.yml$/,
  /^\.gitlab\//,
  /^\.circleci\//,
  /^\.buildkite\//,
  /(^|\/)azure-pipelines[^/]*\.ya?ml$/,
  /(^|\/)Jenkinsfile$/,
  /(^|\/)bitbucket-pipelines\.yml$/,
  /^\.drone\.yml$/,
  /^\.travis\.yml$/,
  /^\.pre-commit-config\.yaml$/,
  /(^|\/)CODEOWNERS$/,
  /(^|\/)renovate\.json5?$/,
  /^\.renovaterc(\.json)?$/,
  // package-manager and registry settings
  /(^|\/)\.npmrc$/,
  /(^|\/)\.yarnrc(\.yml)?$/,
  /(^|\/)\.pypirc$/,
  /(^|\/)pip\.conf$/,
  // build scripts
  /(^|\/)(Makefile|GNUmakefile|Justfile|Taskfile\.ya?ml)$/,
  // scanner configuration: a fix must not silence the scanner
  /(^|\/)\.gitleaks(ignore|\.toml)$/,
  /(^|\/)\.semgrep(ignore|\.ya?ml)$/,
  /(^|\/)\.semgrep\//,
  /(^|\/)\.trivyignore(\.yaml)?$/,
  // a migration that already ran is not run again: changing it would only look like a fix
  /(^|\/)supabase\/migrations\//,
  // instructions and settings for coding agents
  /(^|\/)\.claude\//,
  /(^|\/)\.cursor\//,
  /(^|\/)\.codex\//,
  /(^|\/)(CLAUDE|AGENTS|GEMINI)\.md$/,
  /(^|\/)\.mcp\.json$/,
  /(^|\/)opencode\.jsonc?$/,
];

/** Changed only when the finding is in that very file (e.g. a Dockerfile or Terraform finding). */
const OWN_FILE_ONLY: RegExp[] = [
  /(^|\/)(Dockerfile|Containerfile)[^/]*$/,
  /(^|\/)(docker-)?compose[^/]*\.ya?ml$/,
  /\.(tf|tfvars|hcl)$/,
  /(^|\/)(k8s|kubernetes|helm|charts|manifests)\//,
];

/** A finding in such a file is never a fix agent's work: every change to it would be refused. */
export const neverFixed = (file: string): boolean => ALWAYS.some((re) => re.test(file.replace(/\\/g, "/").replace(/^\.\//, "")));

const MANIFESTS = ["package.json", "pyproject.toml", "setup.py", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "Gemfile"];

/** The nearest directory at or above `file` with a package manifest, relative to root ("" = repo root). */
export function packageDir(root: string, file: string): string {
  let dir = path.posix.dirname(file.replace(/\\/g, "/"));
  for (;;) {
    if (dir === "." || dir === "") return "";
    if (MANIFESTS.some((m) => existsSync(path.join(root, dir, m)))) return dir;
    const up = path.posix.dirname(dir);
    if (up === dir) return "";
    dir = up;
  }
}

/**
 * Files a fix changed that it may not: always-protected files, infrastructure files other than
 * the finding's own, and anything outside the finding's package that is not a test.
 */
export function scopeViolations(root: string, findingFile: string, changed: string[]): string[] {
  const own = findingFile.replace(/\\/g, "/").replace(/^\.\//, "");
  const pkg = packageDir(root, own);
  return changed.filter((raw) => {
    const p = raw.replace(/\\/g, "/").replace(/^\.\//, "");
    if (ALWAYS.some((re) => re.test(p))) return true;
    if (p === own) return false;
    if (OWN_FILE_ONLY.some((re) => re.test(p))) return true;
    if (isTestPath(p)) return false;
    return pkg !== "" && !(p === pkg || p.startsWith(`${pkg}/`));
  });
}

/**
 * Files an upgrade agent may not change while repairing code after a version bump: CI, levi and
 * agent configuration, build scripts, and dependency manifests and lockfiles (levi made the bump
 * itself; any further dependency change goes through `levi deps`). Code and its configuration
 * anywhere in the repository are fair game, since a major upgrade touches many call sites.
 */
export function upgradeScopeViolations(changed: string[]): string[] {
  return changed.filter((raw) => {
    const p = raw.replace(/\\/g, "/").replace(/^\.\//, "");
    return ALWAYS.some((re) => re.test(p)) || OWN_FILE_ONLY.some((re) => re.test(p));
  });
}
