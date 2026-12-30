import type { Finding, Severity } from "../config/schema.js";
import { registryOfToken } from "../detect/publish-checks.js";
import { run, which } from "../util/exec.js";
import { fingerprint } from "./normalize.js";

/**
 * Who can change the default branch, and who looks at it first (opt-in, `scanners.github`)?
 * gh-secure tells whether a branch is protected at all; this reads what the protection asks for and
 * who has access. Only GET requests, with your own gh login. A setting that cannot be read is
 * reported as unread, never as fine.
 */
export const GH = { keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"], env: { NO_COLOR: "1", GH_PROMPT_DISABLED: "1", GH_FORCE_TTY: "" }, input: "" };

export type Reply<T> = { ok: true; data: T } | { ok: false; status: number; message: string };

export async function get<T>(root: string, path: string): Promise<Reply<T>> {
  const r = await run("gh", ["api", "--method", "GET", "--hostname", "github.com", path], { ...GH, cwd: root, timeoutMs: 30_000 });
  let data: unknown;
  try {
    data = JSON.parse(r.stdout);
  } catch {
    data = null;
  }
  if (r.exitCode === 0 && data !== null) return { ok: true, data: data as T };
  const d = data as { status?: string; message?: string } | null;
  return { ok: false, status: Number(d?.status ?? /HTTP (\d{3})/.exec(r.stderr)?.[1] ?? 0), message: String(d?.message ?? r.stderr.trim().split("\n")[0] ?? "").slice(0, 160) };
}

/** Every page of a list, each item cut down to `fields` (a jq object). All of it, or a failure. */
export async function getAll<T>(root: string, path: string, fields: string): Promise<Reply<T[]>> {
  const r = await run("gh", ["api", "--method", "GET", "--hostname", "github.com", "--paginate", path, "--jq", `.[] | ${fields}`], { ...GH, cwd: root, timeoutMs: 5 * 60_000 });
  if (r.exitCode !== 0) return { ok: false, status: Number(/HTTP (\d{3})/.exec(r.stderr)?.[1] ?? 0), message: (r.stderr.trim().split("\n")[0] ?? "").replace(/^gh: /, "").slice(0, 200) };
  try {
    return {
      ok: true,
      data: r.stdout
        .split("\n")
        .filter((l) => l.trim())
        .map((l) => JSON.parse(l) as T),
    };
  } catch {
    return { ok: false, status: 0, message: "GitHub's answer could not be read" };
  }
}

function finding(id: string, severity: Severity, title: string, message: string, helpUri: string, repo: string): Finding {
  // One tool name per setting: what could not be read must not close an earlier finding.
  const tool = `github/${id}`;
  return {
    fingerprint: fingerprint({ tool, ruleId: `github.${id}`, snippet: repo }),
    tool,
    ruleId: `github.${id}`,
    category: `github.${id}`,
    title,
    message,
    severity,
    scannerSeverity: severity,
    fixedVersions: [],
    cwe: [],
    owaspTop10: [id === "outside-access" || id === "admins" ? "A01" : "A03"],
    asvs: ["V15"],
    helpUri,
    absorbed: [],
  };
}

type Rule = { type?: string; parameters?: { required_approving_review_count?: number } };
type Protection = { required_pull_request_reviews?: { required_approving_review_count?: number }; required_status_checks?: object };
type Person = { permissions?: { admin?: boolean; push?: boolean } };
const MAX_ADMINS = 5;

/** One finding for all stored registry tokens, by name. */
export function publishTokens(names: Array<{ name: string; since?: string }>, make: (title: string, message: string) => Finding): Finding | null {
  const hits = [...new Map(names.map((n) => [n.name, n])).values()].flatMap((n) => {
    const r = registryOfToken(n.name);
    return r ? [{ ...n, registry: r.name, how: r.how }] : [];
  });
  if (!hits.length) return null;
  const list = hits.map((h) => `${h.name} (${h.registry}${h.since ? `, set ${h.since.slice(0, 10)}` : ""})`).join(", ");
  return make(
    `${hits.length} registry token(s) stored in the CI settings`,
    `By their names these are for a package registry: ${list}. If one can publish, whoever gets it can publish in your name from anywhere, until it is revoked. Revoke those no pipeline needs; for publishing, use trusted publishing. ${[...new Set(hits.map((h) => h.how))].join(" ")} A token that only reads private packages can stay, if it is limited to reading.`,
  );
}

export async function runGithubControls(root: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const skip = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await which("gh"))) return skip("gh is not installed");
  const view = await run("gh", ["repo", "view", "--json", "nameWithOwner,url,defaultBranchRef"], { ...GH, cwd: root, timeoutMs: 30_000 });
  let v: { nameWithOwner?: string; url?: string; defaultBranchRef?: { name?: string } };
  try {
    v = JSON.parse(view.stdout);
  } catch {
    return skip(`no GitHub repository found for this project: ${view.stderr.trim().split("\n")[0]?.slice(0, 200) || "gh gave no answer"}`);
  }
  const repo = v.nameWithOwner ?? "";
  const branch = v.defaultBranchRef?.name;
  if (!v.url?.startsWith("https://github.com/") || !/^[\w.-]+\/[\w.-]+$/.test(repo)) return skip("only for repositories on github.com");
  if (!branch) return skip("the repository has no default branch yet");

  const b = encodeURIComponent(branch);
  type Secrets = { secrets?: Array<{ name?: string; updated_at?: string }> };
  const [rules, state, protection, people, outside, keys, token, own, shared, envs] = await Promise.all([
    get<Rule[]>(root, `repos/${repo}/rules/branches/${b}?per_page=100`),
    get<{ protected?: boolean }>(root, `repos/${repo}/branches/${b}`),
    get<Protection>(root, `repos/${repo}/branches/${b}/protection`),
    get<Person[]>(root, `repos/${repo}/collaborators?per_page=100`),
    get<Person[]>(root, `repos/${repo}/collaborators?affiliation=outside&per_page=100`),
    get<Array<{ read_only?: boolean }>>(root, `repos/${repo}/keys?per_page=100`),
    get<{ default_workflow_permissions?: string; can_approve_pull_request_reviews?: boolean }>(root, `repos/${repo}/actions/permissions/workflow`),
    // Names and dates only: GitHub never gives a secret's value back.
    get<Secrets>(root, `repos/${repo}/actions/secrets?per_page=100`),
    get<Secrets>(root, `repos/${repo}/actions/organization-secrets?per_page=100`),
    get<{ environments?: Array<{ name?: string }> }>(root, `repos/${repo}/environments?per_page=100`),
  ]);

  const findings: Finding[] = [];
  const tools: string[] = [];
  const unread: string[] = [];
  const settings = `https://github.com/${repo}/settings`;
  const known = (id: string, f: Finding | null) => {
    tools.push(`github/${id}`);
    if (f) findings.push(f);
  };

  // Rulesets are readable for everyone, classic protection only for admins. "Not protected" is an answer too.
  const ruleList = rules.ok && Array.isArray(rules.data) ? rules.data : null;
  const unprotected = (state.ok && state.data.protected === false) || (!protection.ok && protection.status === 404 && /not protected/i.test(protection.message));
  const classic: Protection | null = protection.ok ? protection.data : unprotected ? {} : null;
  const pushers = people.ok && people.data.length < 100 ? people.data.filter((p) => p.permissions?.push).length : undefined;

  const approvals = Math.max(
    0,
    ...(ruleList ?? []).filter((r) => r.type === "pull_request").map((r) => r.parameters?.required_approving_review_count ?? 0),
    classic?.required_pull_request_reviews?.required_approving_review_count ?? 0,
  );
  if (approvals > 0) known("required-reviews", null);
  else if (ruleList && classic) {
    const alone = pushers === 1;
    known(
      "required-reviews",
      finding(
        "required-reviews",
        alone ? "info" : "medium",
        `Changes reach ${branch} without a review`,
        alone
          ? "Only one person can push, so nobody else can review. Require a review as soon as a second person joins; until then required status checks are the best guard."
          : "No rule asks for an approval by a second person, so one stolen account or one mistake is enough to change what you ship. Add a ruleset that requires a pull request with at least one approval.",
        `${settings}/rules`,
        repo,
      ),
    );
  } else unread.push("required-reviews");

  if (ruleList?.some((r) => r.type === "required_status_checks" || r.type === "workflows") || classic?.required_status_checks) known("required-checks", null);
  else if (ruleList && classic)
    known(
      "required-checks",
      finding(
        "required-checks",
        "low",
        `Checks may fail and ${branch} still changes`,
        "No status check is required, so a pull request can be merged while tests or scans fail. Require them in the ruleset.",
        `${settings}/rules`,
        repo,
      ),
    );
  else unread.push("required-checks");

  // Numbers only: people's account names do not belong in a report.
  if (outside.ok) {
    const n = outside.data.filter((p) => p.permissions?.push).length;
    known(
      "outside-access",
      n
        ? finding(
            "outside-access",
            "low",
            `${n} outside collaborator(s) can push`,
            "They are not in the organisation, so its sign-in rules and offboarding do not cover them. Check that each still needs write access.",
            `${settings}/access`,
            repo,
          )
        : null,
    );
  } else unread.push("outside-access");
  if (people.ok) {
    const n = people.data.filter((p) => p.permissions?.admin).length;
    known(
      "admins",
      n > MAX_ADMINS
        ? finding("admins", "low", `${n} people are admin`, "Each of them can switch off every protection of this repository. Give most of them write or maintain instead.", `${settings}/access`, repo)
        : null,
    );
  } else unread.push("admins");
  if (keys.ok) {
    const n = keys.data.filter((k) => k.read_only === false).length;
    known(
      "deploy-keys",
      n
        ? finding(
            "deploy-keys",
            "medium",
            `${n} deploy key(s) can push`,
            "A deploy key belongs to no person, has no second factor and does not expire. Make it read-only, or use a GitHub App with short-lived tokens.",
            `${settings}/keys`,
            repo,
          )
        : null,
    );
  } else unread.push("deploy-keys");
  if (token.ok) {
    const write = token.data.default_workflow_permissions === "write";
    const approve = token.data.can_approve_pull_request_reviews === true;
    known(
      "workflow-token",
      write || approve
        ? finding(
            "workflow-token",
            "medium",
            write ? "Workflows get a token that can write" : "Workflows can approve pull requests",
            `${write ? "Every workflow without its own `permissions` can push code and change releases. Set the default to read. " : ""}${approve ? "A workflow can give the approval that a person should give. Switch that off." : ""}`.trim(),
            `${settings}/actions`,
            repo,
          )
        : null,
    );
  } else unread.push("workflow-token");

  const perEnv = envs.ok
    ? await Promise.all((envs.data.environments ?? []).slice(0, 20).map((e) => get<Secrets>(root, `repos/${repo}/environments/${encodeURIComponent(e.name ?? "")}/secrets?per_page=100`)))
    : [];
  // Organisation secrets do not exist for a personal repository, so their absence is no gap.
  if (own.ok && envs.ok && perEnv.every((e) => e.ok)) {
    const all = [own, shared, ...perEnv].flatMap((r) => (r.ok ? (r.data.secrets ?? []) : []));
    known(
      "publish-tokens",
      publishTokens(
        all.map((s) => ({ name: s.name ?? "", since: s.updated_at })),
        (title, message) => finding("publish-tokens", "medium", title, message, `${settings}/secrets/actions`, repo),
      ),
    );
  } else unread.push("publish-tokens");

  return { findings, tools, ...(unread.length ? { note: `could not read: ${unread.join(", ")} (most need admin rights on ${repo})` } : {}) };
}
