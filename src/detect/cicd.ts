import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { isLocked, readActionsLock } from "./actions-lock.js";
import { installFindings } from "./install-checks.js";
import { packageManagerFindings } from "./package-managers.js";
import { publishFindings } from "./publish-checks.js";
import { type Advice, ciAdvice } from "./advice.js";
import { fingerprint } from "../scanners/normalize.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * CI/CD security review, deterministic and offline:
 *  1. inventory: which pipelines exist and which security tooling they run
 *     (SAST, secrets, dependencies, supply-chain hardening, IaC/containers);
 *  2. gaps: categories nothing covers;
 *  3. findings: risky GitHub Actions patterns (pwn requests, script
 *     injection, unpinned third-party actions, broad token permissions,
 *     curl | sh, ...) plus curl | sh in other CI systems, as ledger findings.
 * zizmor, when installed, is run as well by `levi scan` and replaces the
 * built-in GitHub Actions rules (it covers far more), except curl | sh.
 */

export interface CiTool {
  category: CiCategory;
  tool: string;
  file: string;
}
export type CiCategory = "sast" | "secrets" | "dependencies" | "supply-chain" | "iac-containers" | "dast";

export interface CiReport {
  providers: string[];
  files: string[];
  tooling: CiTool[];
  /** Categories with no tool in any pipeline. */
  gaps: CiCategory[];
  findings: Finding[];
  /** Existing tools for what levi cannot do: build isolation, monitoring between runs. */
  advice: Advice[];
}

const PROVIDERS: Array<[string, RegExp]> = [
  ["github-actions", /^\.github\/workflows\/[^/]+\.ya?ml$/],
  ["gitlab-ci", /^\.gitlab-ci\.yml$|^\.gitlab\/ci\/.+\.ya?ml$/],
  ["circleci", /^\.circleci\/config\.ya?ml$/],
  ["azure-pipelines", /(^|\/)azure-pipelines[^/]*\.ya?ml$/],
  ["bitbucket", /^bitbucket-pipelines\.yml$/],
  ["jenkins", /(^|\/)Jenkinsfile[^/]*$/],
  ["buildkite", /^\.buildkite\/.+\.ya?ml$/],
  ["drone", /^\.drone\.ya?ml$/],
  ["travis", /^\.travis\.yml$/],
  ["pre-commit", /^\.pre-commit-config\.ya?ml$/],
];
const CONFIG_FILES: Array<[string, RegExp, CiCategory]> = [
  ["dependabot", /^\.github\/dependabot\.ya?ml$/, "dependencies"],
  ["renovate", /^(\.github\/)?(renovate\.json5?|\.renovaterc(\.json)?)$/, "dependencies"],
];

const TOOLING: Array<[CiCategory, string, RegExp]> = [
  ["sast", "codeql", /github\/codeql-action/i],
  ["sast", "opengrep", /\bopengrep\b/i],
  ["sast", "semgrep", /\bsemgrep\b/i],
  ["sast", "sonarqube", /\bsonar(qube|cloud|-scanner|source)\b/i],
  ["sast", "snyk code", /\bsnyk\s+code\b/i],
  ["sast", "bandit", /\bbandit\b/i],
  ["sast", "gosec", /\bgosec\b/i],
  ["sast", "brakeman", /\bbrakeman\b/i],
  ["sast", "levi", /\blevi\s+scan\b/i],
  ["secrets", "gitleaks", /\bgitleaks\b/i],
  ["secrets", "trufflehog", /\btrufflehog\b/i],
  ["secrets", "detect-secrets", /\bdetect-secrets\b/i],
  ["secrets", "ggshield", /\bggshield\b/i],
  ["dependencies", "osv-scanner", /\bosv-scanner\b/i],
  ["dependencies", "dependency-review", /actions\/dependency-review-action/i],
  ["dependencies", "trivy", /\btrivy\b/i],
  ["dependencies", "grype", /\bgrype\b/i],
  ["dependencies", "snyk", /\bsnyk\b(?!\s+code)/i],
  ["dependencies", "socket", /\bsocket(dev|security)?\b.*\b(scan|ci|npm)\b|SocketDev\//i],
  ["dependencies", "npm/pnpm/yarn audit", /\b(npm|pnpm|yarn)\s+audit\b/i],
  ["dependencies", "pip-audit", /\bpip-audit\b/i],
  ["dependencies", "govulncheck", /\bgovulncheck\b/i],
  ["dependencies", "cargo-audit", /\bcargo[- ]audit\b/i],
  ["dependencies", "levi deps", /\blevi\s+deps\b/i],
  ["supply-chain", "openssf scorecard", /ossf\/scorecard-action/i],
  ["supply-chain", "harden-runner", /step-security\/harden-runner/i],
  ["supply-chain", "slsa provenance", /slsa-framework\/slsa-github-generator|actions\/attest-build-provenance/i],
  ["supply-chain", "sigstore/cosign", /\bcosign\b|sigstore\//i],
  ["supply-chain", "zizmor", /\bzizmor\b/i],
  ["supply-chain", "safe-chain", /\bsafe-chain\b/i],
  ["supply-chain", "socket firewall", /\bsfw\b|SocketDev\/action/i],
  ["supply-chain", "guarddog", /\bguarddog\b/i],
  ["supply-chain", "actionlint", /\bactionlint\b/i],
  ["iac-containers", "checkov", /\bcheckov\b/i],
  ["iac-containers", "tfsec", /\btfsec\b/i],
  ["iac-containers", "kics", /\bkics\b/i],
  ["iac-containers", "hadolint", /\bhadolint\b/i],
  ["iac-containers", "trivy config", /\btrivy\s+(config|fs|image)\b/i],
  ["dast", "zap", /\bzap(roxy)?\b|zaproxy\//i],
  ["dast", "nuclei", /\bnuclei\b/i],
];
const CATEGORIES: CiCategory[] = ["sast", "secrets", "dependencies", "supply-chain", "iac-containers", "dast"];

// ---------------------------------------------------------------------------
// GitHub Actions rules (line-based, so every finding has a line)
// ---------------------------------------------------------------------------

interface Rule {
  id: string;
  severity: Severity;
  cwe: string[];
  top10: string[];
  asvs: string[];
  title: string;
  message: string;
}

const R: Record<string, Rule> = {
  prTarget: {
    id: "ci.gha.pull-request-target-checkout",
    severity: "critical",
    cwe: ["CWE-829"],
    top10: ["A03", "A08"],
    asvs: ["V15"],
    title: "pull_request_target checks out untrusted PR code",
    message:
      "This workflow runs on pull_request_target (with repository secrets and a write token) and checks out the pull request's head. Any fork can then run code with those privileges ('pwn request'). Use pull_request, or never check out or execute PR code in this job.",
  },
  injection: {
    id: "ci.gha.script-injection",
    severity: "high",
    cwe: ["CWE-78", "CWE-94"],
    top10: ["A05", "A03"],
    asvs: ["V1", "V15"],
    title: "Untrusted GitHub context expanded inside a run: script",
    message:
      'An attacker-controlled value (issue/PR title or body, branch name, commit message, ...) is pasted into a shell script with ${{ }}. Pass it through an env: variable and reference "$VAR" instead.',
  },
  unpinned: {
    id: "ci.gha.unpinned-action",
    severity: "medium",
    cwe: ["CWE-829"],
    top10: ["A03"],
    asvs: ["V15"],
    title: "Third-party action not pinned to a commit SHA",
    message:
      "A tag or branch can be moved to malicious code (as in the tj-actions/changed-files compromise). Pin third-party actions to a full 40-character commit SHA, with the version in a comment.",
  },
  unpinnedFirstParty: {
    id: "ci.gha.unpinned-first-party-action",
    severity: "low",
    cwe: ["CWE-829"],
    top10: ["A03"],
    asvs: ["V15"],
    title: "GitHub-owned action not pinned to a commit SHA",
    message: "actions/* and github/* tags are lower risk, but a SHA pin makes builds reproducible and immune to tag moves.",
  },
  unpinnedImage: {
    id: "ci.gha.image-unpinned",
    severity: "low",
    cwe: ["CWE-829"],
    top10: ["A03"],
    asvs: ["V15"],
    title: "Container action not pinned to a digest",
    message: "A tag can be moved to another image. Use docker://name@sha256:... instead.",
  },
  writeAll: {
    id: "ci.gha.write-all-permissions",
    severity: "high",
    cwe: ["CWE-250"],
    top10: ["A01", "A03"],
    asvs: ["V8", "V15"],
    title: "Workflow grants write-all token permissions",
    message: "Grant only the scopes each job needs (e.g. permissions: contents: read).",
  },
  noPermissions: {
    id: "ci.gha.default-permissions",
    severity: "medium",
    cwe: ["CWE-250"],
    top10: ["A01", "A03"],
    asvs: ["V8", "V15"],
    title: "Workflow has no permissions: block",
    message: "Without permissions:, the GITHUB_TOKEN gets the repository default, which is read/write on older repositories. Add a top-level permissions: {contents: read} and widen per job.",
  },
  curlPipe: {
    id: "ci.curl-pipe-shell",
    severity: "medium",
    cwe: ["CWE-494"],
    top10: ["A03", "A08"],
    asvs: ["V15"],
    title: "Pipeline pipes a download straight into a shell",
    message: "curl | sh runs whatever the server returns, unverified. Download a pinned version, check its SHA-256 or signature, then run it.",
  },
  unsecureCommands: {
    id: "ci.gha.allow-unsecure-commands",
    severity: "high",
    cwe: ["CWE-94"],
    top10: ["A05", "A03"],
    asvs: ["V15"],
    title: "ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled",
    message: "This re-enables the deprecated set-env/add-path workflow commands, which let log output inject environment variables.",
  },
  selfHostedPr: {
    id: "ci.gha.self-hosted-runner-on-pr",
    severity: "medium",
    cwe: ["CWE-829"],
    top10: ["A03"],
    asvs: ["V15"],
    title: "Self-hosted runner used by a pull-request workflow",
    message: "Pull requests from forks can run code on a persistent self-hosted machine. Use GitHub-hosted or ephemeral runners for PRs.",
  },
  persistCreds: {
    id: "ci.gha.checkout-persist-credentials",
    severity: "low",
    cwe: ["CWE-522"],
    top10: ["A04"],
    asvs: ["V13"],
    title: "actions/checkout keeps the token in .git/config",
    message: "Set persist-credentials: false unless later steps push, so the token cannot leak through artifacts or caches.",
  },
  secretsInherit: {
    id: "ci.gha.secrets-inherit",
    severity: "low",
    cwe: ["CWE-200"],
    top10: ["A01"],
    asvs: ["V13"],
    title: "Reusable workflow called with secrets: inherit",
    message: "Pass only the secrets the called workflow needs.",
  },
};

const UNTRUSTED_CTX =
  /\$\{\{\s*[^}]*(github\.event\.(issue|pull_request|comment|review|review_comment|discussion|discussion_comment|pages|head_commit|commits|workflow_run|release)\b[^}]*\b(title|body|ref|label|labels|name|message|email|head_ref|head_branch|page_name|default_branch|description)\b|github\.head_ref)[^}]*\}\}/;
const CURL_PIPE = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/;

function mk(rule: Rule, file: string, line: number, snippet: string): Finding {
  return {
    fingerprint: fingerprint({ tool: "levi-ci", ruleId: rule.id, file, snippet }),
    tool: "levi-ci",
    ruleId: rule.id,
    category: rule.id,
    title: rule.title,
    message: rule.message,
    severity: rule.severity,
    scannerSeverity: rule.severity,
    file,
    line,
    fixedVersions: [],
    cwe: rule.cwe,
    owaspTop10: rule.top10,
    asvs: rule.asvs,
    absorbed: [],
  };
}

const indentOf = (l: string) => l.length - l.trimStart().length;

/**
 * Rules kept when zizmor replaces the built-in GitHub Actions rules, because zizmor does not have them,
 * or (a tagged docker:// image) reports them only in its "auditor" persona, which levi does not use.
 */
const NOT_IN_ZIZMOR = new Set([R.curlPipe!.id, "ci.gha.image-unpinned"]);

export function githubActionsFindings(file: string, text: string, locked?: Set<string>): Finding[] {
  const out: Finding[] = [];
  const lines = text.split("\n");
  const triggers = /^\s*(on:|"on":|'on':)|^\s{0,4}-?\s*(pull_request_target|pull_request|issue_comment|workflow_run)\b/m;
  const onPrTarget = /\bpull_request_target\b/.test(text);
  const onPr = /\bpull_request(_target)?\b/.test(text) && triggers.test(text);

  if (!/^permissions\s*:/m.test(text)) out.push(mk(R.noPermissions!, file, 1, "no top-level permissions"));

  let runIndent = -1; // indentation of the current `run:` key; -1 = not in a run block
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    const n = i + 1;
    const t = l.trim();
    if (t.startsWith("#")) continue;

    // Track multi-line `run: |` blocks.
    if (runIndent >= 0 && t !== "" && indentOf(l) <= runIndent) runIndent = -1;
    const runKey = /^(\s*)(-\s+)?run\s*:\s*(.*)$/.exec(l);
    const inRun = runIndent >= 0 || !!runKey;
    if (runKey) runIndent = (runKey[1]?.length ?? 0) + (runKey[2]?.length ?? 0);

    if (inRun && UNTRUSTED_CTX.test(l)) out.push(mk(R.injection!, file, n, t));
    if (inRun && CURL_PIPE.test(l)) out.push(mk(R.curlPipe!, file, n, t));

    const uses = /^\s*(-\s+)?uses\s*:\s*["']?([^"'\s#]+)/.exec(l);
    if (uses) {
      const ref = uses[2]!;
      if (ref.startsWith("docker://") && !/@sha256:[0-9a-f]{64}$/.test(ref)) out.push(mk(R.unpinnedImage!, file, n, t));
      if (!ref.startsWith("./") && !ref.startsWith("docker://")) {
        const [action, version] = ref.split("@");
        if ((!version || !/^[0-9a-f]{40}$/.test(version)) && !isLocked(locked, ref)) {
          const firstParty = /^(actions|github)\//.test(action ?? "");
          out.push(mk(firstParty ? R.unpinnedFirstParty! : R.unpinned!, file, n, t));
        }
        if (ref.startsWith("actions/checkout@")) {
          // Look through this step's `with:` for persist-credentials: false, and for a PR head ref.
          const stepIndent = indentOf(l) - (uses[1] ? 0 : 2);
          let persistOff = false;
          for (let j = i + 1; j < lines.length; j++) {
            const lj = lines[j]!;
            if (lj.trim() === "") continue;
            if (indentOf(lj) <= stepIndent && /^\s*-\s/.test(lj)) break;
            if (indentOf(lj) < stepIndent) break;
            if (/persist-credentials\s*:\s*false/.test(lj)) persistOff = true;
            if (onPrTarget && /^\s*ref\s*:.*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs\/pull\/)/.test(lj)) {
              out.push(mk(R.prTarget!, file, j + 1, lj.trim()));
            }
          }
          if (!persistOff) out.push(mk(R.persistCreds!, file, n, t));
        }
      }
    }
    if (/^\s*permissions\s*:\s*write-all\b/.test(l)) out.push(mk(R.writeAll!, file, n, t));
    if (/ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*["']?true/i.test(l)) out.push(mk(R.unsecureCommands!, file, n, t));
    if (onPr && /^\s*runs-on\s*:.*self-hosted/.test(l)) out.push(mk(R.selfHostedPr!, file, n, t));
    if (/^\s*secrets\s*:\s*inherit\b/.test(l)) out.push(mk(R.secretsInherit!, file, n, t));
  }
  return out;
}

/** Other CI systems: only the curl | sh check (their script syntax varies too much). */
function genericFindings(file: string, text: string): Finding[] {
  return text.split("\n").flatMap((l, i) => (CURL_PIPE.test(l) && !l.trim().startsWith("#") ? [mk(R.curlPipe!, file, i + 1, l.trim())] : []));
}

function ciFiles(root: string): string[] {
  const visible = visibleFiles(root);
  if (visible) return visible.filter((f) => !f.split("/").some((d) => IGNORED_DIRS.has(d) && d !== ".github"));
  // Not a git repo: probe the usual locations.
  const probe = [
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "requirements.txt",
    "Cargo.toml",
    "Cargo.lock",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
    "Dockerfile",
    ".gitlab-ci.yml",
    ".circleci/config.yml",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    "Jenkinsfile",
    ".travis.yml",
    ".drone.yml",
    ".pre-commit-config.yaml",
    ".github/dependabot.yml",
    ".github/renovate.json",
    "renovate.json",
  ];
  const found = probe.filter((f) => existsSync(path.join(root, f)));
  for (const d of [".github/workflows", ".buildkite", ".gitlab/ci"]) {
    try {
      for (const e of readdirSync(path.join(root, d), { withFileTypes: true })) if (e.isFile()) found.push(`${d}/${e.name}`);
    } catch {
      /* absent */
    }
  }
  return found;
}

export function analyzeCi(root: string, opts: { skipGithubActionsRules?: boolean } = {}): CiReport {
  const all = ciFiles(root);
  const providers = new Set<string>();
  const files: string[] = [];
  const pipelines: string[] = [];
  const tooling: CiTool[] = [];
  const findings: Finding[] = packageManagerFindings(root);
  const lock = readActionsLock(root);
  const texts: string[] = [];

  for (const f of all) {
    const prov = PROVIDERS.find(([, re]) => re.test(f));
    const cfg = CONFIG_FILES.find(([, re]) => re.test(f));
    if (!prov && !cfg) continue;
    files.push(f);
    if (cfg) {
      tooling.push({ category: cfg[2], tool: cfg[0], file: f });
      continue;
    }
    providers.add(prov![0]);
    if (prov![0] !== "pre-commit") pipelines.push(f);
    let text: string;
    try {
      text = readFileSync(path.join(root, f), "utf8");
    } catch {
      continue;
    }
    if (prov![0] !== "pre-commit") texts.push(text);
    for (const [category, tool, re] of TOOLING) {
      if (re.test(text) && !tooling.some((t) => t.tool === tool && t.file === f)) tooling.push({ category, tool, file: f });
    }
    if (prov![0] === "github-actions") {
      const gha = githubActionsFindings(f, text, lock.get(f));
      findings.push(...(opts.skipGithubActionsRules ? gha.filter((x) => NOT_IN_ZIZMOR.has(x.ruleId)) : gha));
    } else if (prov![0] !== "pre-commit") {
      findings.push(...genericFindings(f, text));
    }
  }
  // Not among the GitHub Actions rules, so these stay when zizmor replaces them.
  findings.push(...installFindings(root, all, pipelines), ...publishFindings(root, pipelines));
  const covered = new Set(tooling.map((t) => t.category));
  const gaps = providers.size === 0 ? [] : CATEGORIES.filter((c) => !covered.has(c) && c !== "dast");
  return { providers: [...providers], files, tooling, gaps, findings, advice: ciAdvice({ providers: pipelines.length ? [...providers] : [], tooling }, texts) };
}

export function ciSummary(r: CiReport): string {
  if (r.providers.length === 0) return "no CI/CD pipelines found";
  const by = (c: CiCategory) => [...new Set(r.tooling.filter((t) => t.category === c).map((t) => t.tool))];
  const parts = CATEGORIES.map((c) => `${c}: ${by(c).join(", ") || "—"}`);
  return `${r.providers.join(", ")} · ${parts.join(" · ")}`;
}
