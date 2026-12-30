import type { Finding, Severity } from "../config/schema.js";
import { analyzeCi } from "../detect/cicd.js";
import { run, which } from "../util/exec.js";
import { fingerprint } from "./normalize.js";

/**
 * GitHub Security Lab's gh-secure (opt-in): are the repository's security settings on GitHub
 * switched on? Without a subcommand the extension CHANGES those settings, so levi only ever
 * runs `status`, which reads them.
 */
export const GH_SECURE_REPO = "GitHubSecurityLab/gh-secure";
const GH = { keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"], env: { NO_COLOR: "1", GH_PROMPT_DISABLED: "1", GH_FORCE_TTY: "" }, input: "" };

type State = "enabled" | "disabled" | "unknown";
interface Check {
  id: string;
  /** Label in the Bash version (0.x/1.x) and in the Go version (2.x). */
  labels: string[];
  severity: Severity;
  title: string;
  message: string;
}

const CHECKS: Check[] = [
  {
    id: "branch-protection",
    labels: ["Branch Protection", "Legacy branch protection"],
    severity: "medium",
    title: "Default branch is not protected on GitHub",
    message: "Anyone with write access can push to it directly, force-push or delete it. Add a ruleset or branch protection.",
  },
  {
    id: "push-protection",
    labels: ["Secret Scanning Push Protection", "Secret scanning push protection"],
    severity: "medium",
    title: "Secret scanning push protection is off",
    message: "GitHub does not stop pushes that contain known kinds of credentials. Private repositories need GitHub Secret Protection for this.",
  },
  {
    id: "dependabot-alerts",
    labels: ["Dependabot Alerts", "Dependabot alerts"],
    severity: "medium",
    title: "Dependabot alerts are off",
    message: "GitHub does not report newly published vulnerabilities and malware in the dependencies.",
  },
  {
    id: "dependabot-updates",
    labels: ["Dependabot Security Updates", "Dependabot security updates"],
    severity: "low",
    title: "Dependabot security updates are off",
    message: "GitHub does not open pull requests for vulnerable dependencies.",
  },
  {
    id: "code-scanning",
    labels: ["Code Scanning (CodeQL)", "CodeQL default setup"],
    severity: "low",
    title: "No code scanning on GitHub",
    message: "CodeQL default setup is off and levi found no code scanning in the pipelines. Private repositories may need GitHub Code Security for CodeQL.",
  },
  {
    id: "private-reporting",
    labels: ["Private Vulnerability Reporting", "Private vulnerability reporting"],
    severity: "low",
    title: "Private vulnerability reporting is off",
    message: "People who find a vulnerability have no private way to report it on GitHub.",
  },
  {
    id: "immutable-releases",
    labels: ["Immutable releases"],
    severity: "low",
    title: "Releases can be changed after publishing",
    message: "Tags and files of published releases can be replaced. Turn on immutable releases; release workflows must then attach files before publishing.",
  },
];

export interface GhSecureStatus {
  states: Map<string, State>;
  rulesets: number;
  /** The Go version tells "off" from "could not find out"; the Bash version calls both "not enabled". */
  reliable: boolean;
  /** Publishing jobs without build provenance (Go version only). */
  missingProvenance: Array<{ workflow: string; job: string; publisher: string }>;
}

export function parseStatus(text: string): GhSecureStatus {
  const out: GhSecureStatus = { states: new Map(), rulesets: 0, reliable: /^Check\s+State\s*$/m.test(text), missingProvenance: [] };
  for (const line of text.split(/\r?\n/)) {
    const go = /^(\S.*?)\s{2,}(enabled|disabled|unknown|unsupported|not applicable)\s*$/.exec(line);
    const bash = /^\s+([✓✗])\s+(.+?)(?: — not enabled)?\s*$/.exec(line);
    const label = out.reliable ? go?.[1] : bash?.[2];
    const check = CHECKS.find((c) => label && c.labels.includes(label));
    if (check) out.states.set(check.id, out.reliable ? (go![2] === "enabled" || go![2] === "disabled" ? (go![2] as State) : "unknown") : bash![1] === "✓" ? "enabled" : "disabled");
    const rules = /Active rulesets: (\d+)/.exec(line) ?? /(\d+) active ruleset\(s\) found/.exec(line);
    if (rules) out.rulesets = Number(rules[1]);
    const gap = /^\s+missing (\S+) job (.+?) \[(.+?)\]:/.exec(line);
    if (gap) out.missingProvenance.push({ workflow: gap[1]!, job: gap[2]!, publisher: gap[3]! });
  }
  return out;
}

/** The installed gh-secure version, or null. Another extension may also be called "secure": it is not run. */
export async function ghSecureVersion(): Promise<string | null> {
  if (!(await which("gh"))) return null;
  const r = await run("gh", ["extension", "list"], { ...GH, timeoutMs: 15_000 });
  const row = r.stdout
    .split("\n")
    .map((l) => l.split("\t").map((c) => c.trim()))
    .find((c) => c[0] === "gh secure" && c[1]?.toLowerCase() === GH_SECURE_REPO.toLowerCase());
  return row ? row[2] || "installed" : null;
}

function finding(id: string, severity: Severity, title: string, message: string, helpUri: string, anchor: string): Finding {
  const ruleId = `github.${id}`;
  // One tool name per setting: a setting that could not be read must not close its earlier finding.
  const tool = `gh-secure/${id}`;
  const supplyChain = !["push-protection", "private-reporting"].includes(id);
  return {
    fingerprint: fingerprint({ tool, ruleId, snippet: anchor }),
    tool,
    ruleId,
    category: ruleId,
    title,
    message,
    severity,
    scannerSeverity: severity,
    fixedVersions: [],
    cwe: [],
    owaspTop10: [supplyChain ? "A03" : "A02"],
    asvs: ["V15"],
    helpUri,
    absorbed: [],
  };
}

export async function runGhSecure(root: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const skip = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await ghSecureVersion())) return skip(`gh-secure not installed (gh extension install ${GH_SECURE_REPO})`);

  const view = await run("gh", ["repo", "view", "--json", "nameWithOwner,url,visibility,viewerPermission"], { ...GH, cwd: root, timeoutMs: 30_000 });
  let repo: { nameWithOwner: string; url: string; visibility: string; viewerPermission: string };
  try {
    repo = JSON.parse(view.stdout);
  } catch {
    return skip(`no GitHub repository found for this project: ${view.stderr.trim().split("\n")[0]?.slice(0, 200) || "gh gave no answer"}`);
  }
  // owner/name carries no host, and the extension would look on github.com.
  if (!repo.url?.startsWith("https://github.com/") || !/^[\w.-]+\/[\w.-]+$/.test(repo.nameWithOwner)) return skip("gh-secure is only used for repositories on github.com");

  // `extension exec`, so that a gh alias called "secure" cannot take its place.
  const r = await run("gh", ["extension", "exec", "secure", "status", "--repo", repo.nameWithOwner], { ...GH, cwd: root, timeoutMs: 3 * 60_000 });
  const status = parseStatus(r.stdout);
  if (status.states.size === 0) return skip(`gh-secure gave no status (exit ${r.exitCode}): ${(r.stderr || r.stdout).trim().slice(-200)}`);
  if (!status.reliable && repo.viewerPermission !== "ADMIN") {
    return skip(`this version of gh-secure needs admin rights on ${repo.nameWithOwner}: without them it reports settings it cannot read as off`);
  }

  const isPublic = repo.visibility === "PUBLIC";
  const help = `${repo.url}/settings/security_analysis`;
  const findings: Finding[] = [];
  const tools: string[] = [];
  const unread: string[] = [];
  for (const c of CHECKS) {
    // Exists for public repositories only.
    if (c.id === "private-reporting" && !isPublic) {
      tools.push(`gh-secure/${c.id}`);
      continue;
    }
    const state = status.states.get(c.id);
    if (!state || state === "unknown") {
      // The Bash version has no check for immutable releases.
      if (state || status.reliable) unread.push(c.id);
      continue;
    }
    tools.push(`gh-secure/${c.id}`);
    if (state === "enabled") continue;
    if (c.id === "code-scanning" && analyzeCi(root).tooling.some((t) => t.category === "sast")) continue;
    const ruled = c.id === "branch-protection" && status.rulesets > 0;
    findings.push(
      ruled
        ? finding(
            c.id,
            "info",
            "Check that a ruleset covers the default branch",
            `There is no classic branch protection, but ${status.rulesets} active ruleset(s). gh-secure cannot tell whether they cover the default branch.`,
            `${repo.url}/settings/rules`,
            repo.nameWithOwner,
          )
        : finding(c.id, c.severity, c.title, c.message, c.id === "branch-protection" ? `${repo.url}/settings/rules` : help, repo.nameWithOwner),
    );
  }
  // The provenance part is only there when the workflows could be read.
  if (/^Workflow provenance attestation adoption/m.test(r.stdout)) {
    tools.push("gh-secure/provenance");
    // Private repositories need GitHub Enterprise Cloud for attestations.
    for (const p of isPublic ? status.missingProvenance : []) {
      findings.push(
        finding(
          "provenance",
          "low",
          `No build provenance for what ${p.workflow} publishes`,
          `Job ${p.job} publishes (${p.publisher}) without an attestation, so users cannot check where it was built.`,
          "https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations",
          `${repo.nameWithOwner} ${p.workflow} ${p.job} ${p.publisher}`,
        ),
      );
    }
  }
  return { findings, tools, ...(unread.length ? { note: `could not read: ${unread.join(", ")} (needs admin rights, or not available on this plan)` } : {}) };
}
