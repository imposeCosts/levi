import type { Finding, Severity } from "../config/schema.js";
import { run, which } from "../util/exec.js";
import { publishTokens } from "./github.js";
import { fingerprint } from "./normalize.js";

/**
 * The checks of github.ts for a project on GitLab (opt-in, `scanners.gitlab`), with your own glab
 * login. One GraphQL query that names every field it wants: the REST API would send the values of
 * CI variables along. A setting that cannot be read is reported as unread, never as fine.
 */
export const QUERY = `query($path: ID!) { project(fullPath: $path) {
  webUrl onlyAllowMergeIfPipelineSucceeds repository { rootRef }
  ciCdSettings { inboundJobTokenScopeEnabled pushRepositoryForJobTokenAllowed }
  branchRules { nodes { name isDefault isProtected
    approvalRules { nodes { approvalsRequired } }
    branchProtection { allowForcePush pushAccessLevels { nodes { accessLevel deployKey { id } } } } } }
  projectMembers(first: 100) { pageInfo { hasNextPage } nodes { accessLevel { integerValue } } }
  ciVariables(first: 100) { pageInfo { hasNextPage } nodes { key protected masked } }
  inheritedCiVariables(first: 100) { nodes { key } }
} }`;

type Nodes<T> = { nodes?: Array<T | null> | null; pageInfo?: { hasNextPage?: boolean } } | null;
interface Project {
  webUrl?: string;
  onlyAllowMergeIfPipelineSucceeds?: boolean | null;
  repository?: { rootRef?: string | null } | null;
  ciCdSettings?: { inboundJobTokenScopeEnabled?: boolean | null; pushRepositoryForJobTokenAllowed?: boolean | null } | null;
  branchRules?: Nodes<{
    name?: string;
    isDefault?: boolean;
    isProtected?: boolean;
    approvalRules?: Nodes<{ approvalsRequired?: number | null }>;
    branchProtection?: { allowForcePush?: boolean; pushAccessLevels?: Nodes<{ accessLevel?: number; deployKey?: object | null }> } | null;
  }>;
  projectMembers?: Nodes<{ accessLevel?: { integerValue?: number } }>;
  ciVariables?: Nodes<{ key?: string; protected?: boolean; masked?: boolean }>;
  inheritedCiVariables?: Nodes<{ key?: string }>;
}

const DEVELOPER = 30;
const MAINTAINER = 40;
const MAX_MAINTAINERS = 5;

/** Host and project of a git remote. Null for GitHub and for anything that is not host/group/name. */
export function gitlabRemote(url: string): { host: string; path: string } | null {
  const m = /^(?:https?:\/\/(?:[^/@]*@)?|ssh:\/\/(?:[^/@]*@)?|[\w.-]+@)([\w.-]+)(?::\d+)?[/:]([\w.-]+(?:\/[\w.-]+)+?)(?:\.git)?\/?$/.exec(url.trim());
  return m && !/(^|\.)github\.com$|(^|\.)bitbucket\.org$/i.test(m[1]!) ? { host: m[1]!, path: m[2]!.replace(/\.git$/, "") } : null;
}

export async function runGitlabControls(root: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const skip = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await which("glab"))) return skip("glab is not installed (https://gitlab.com/gitlab-org/cli)");
  const remote = await run("git", ["remote", "get-url", "origin"], { cwd: root, timeoutMs: 10_000, quiet: true });
  const at = remote.exitCode === 0 ? gitlabRemote(remote.stdout) : null;
  if (!at) return skip('the remote "origin" is not a GitLab project');
  // The token of the environment only goes to gitlab.com; for another host glab uses its own login there.
  const r = await run("glab", ["api", "graphql", "--hostname", at.host, "-f", `query=${QUERY}`, "-f", `path=${at.path}`], {
    cwd: root,
    timeoutMs: 45_000,
    ...(at.host === "gitlab.com" ? { keepEnv: ["GITLAB_TOKEN"] } : {}),
    env: { NO_COLOR: "1", GLAB_CHECK_UPDATE: "false", NO_PROMPT: "true" },
    input: "",
  });
  let reply: { data?: { project?: Project | null } | null; errors?: Array<{ message?: string }> };
  try {
    reply = JSON.parse(r.stdout) as typeof reply;
  } catch {
    return skip(`glab gave no answer: ${r.stderr.trim().split("\n")[0]?.slice(0, 200) || `exit ${r.exitCode}`} (are you logged in? glab auth login)`);
  }
  const p = reply.data?.project;
  if (!p) return skip(`cannot read ${at.path} on ${at.host}: ${reply.errors?.[0]?.message?.slice(0, 200) ?? "not found, or no access"}`);

  const findings: Finding[] = [];
  const tools: string[] = [];
  const unread: string[] = [];
  const settings = `https://${at.host}/${at.path}/-/settings`;
  const finding = (id: string, severity: Severity, title: string, message: string, page: string): Finding => ({
    // One tool name per setting: what could not be read must not close an earlier finding.
    fingerprint: fingerprint({ tool: `gitlab/${id}`, ruleId: `gitlab.${id}`, snippet: at.path }),
    tool: `gitlab/${id}`,
    ruleId: `gitlab.${id}`,
    category: `gitlab.${id}`,
    title,
    message,
    severity,
    scannerSeverity: severity,
    fixedVersions: [],
    cwe: [],
    owaspTop10: [id === "maintainers" ? "A01" : "A03"],
    asvs: ["V15"],
    helpUri: `${settings}/${page}`,
    absorbed: [],
  });
  const known = (id: string, f: Finding | null) => {
    tools.push(`gitlab/${id}`);
    if (f) findings.push(f);
  };
  const list = <T>(n: Nodes<T> | undefined): T[] | null => (n?.nodes ? n.nodes.filter((x): x is T & {} => x !== null) : null);

  const branch = p.repository?.rootRef ?? "the default branch";
  // Someone without the rights gets an empty list, not an error: that must not read as "no rules".
  // These settings are only shown to maintainers, so their absence tells who is asking.
  const maintainer = !!p.ciCdSettings;
  const rules = maintainer ? list(p.branchRules) : null;
  const members = !maintainer || p.projectMembers?.pageInfo?.hasNextPage ? null : list(p.projectMembers);
  const pushers = members?.filter((m) => (m.accessLevel?.integerValue ?? 0) >= DEVELOPER).length;
  const own = rules?.find((x) => x.isDefault);
  if (!rules) unread.push("protected-branch", "direct-push", "required-reviews");
  else if (!own?.isProtected) {
    known(
      "protected-branch",
      finding(
        "protected-branch",
        "high",
        `${branch} is not protected`,
        "Everyone with Developer access can push to it, overwrite its history and delete it. Protect the branch.",
        "repository#js-protected-branches-settings",
      ),
    );
    known("direct-push", null);
  } else {
    const b = own.branchProtection;
    if (b)
      known(
        "protected-branch",
        b.allowForcePush
          ? finding(
              "protected-branch",
              "medium",
              `History of ${branch} can be overwritten`,
              "Force push is allowed on the protected branch, so reviewed changes can be replaced later. Switch it off.",
              "repository#js-protected-branches-settings",
            )
          : null,
      );
    else unread.push("protected-branch");
    const push = list(b?.pushAccessLevels);
    // Level 0 is "No one"; a deploy key is an entry of its own.
    const direct = push?.filter((l) => l.deployKey || (l.accessLevel ?? 0) > 0);
    if (!direct) unread.push("direct-push");
    else if (pushers === 1 && !direct.some((l) => l.deployKey)) known("direct-push", null);
    else
      known(
        "direct-push",
        direct.length
          ? finding(
              "direct-push",
              direct.some((l) => l.deployKey) ? "medium" : "low",
              `${direct.some((l) => l.deployKey) ? "A deploy key" : "People"} can push to ${branch} without a merge request`,
              'Such a change is never reviewed. Set "Allowed to push and merge" to "No one", so everything goes through a merge request.',
              "repository#js-protected-branches-settings",
            )
          : null,
      );
  }
  if (rules) {
    // Rules for all branches count too. GitLab Free has no required approvals: the list is then null.
    const approvals = rules.filter((x) => x.isDefault || /^All (protected )?branches$/i.test(x.name ?? "")).map((x) => list(x.approvalRules));
    const needed = Math.max(0, ...approvals.flatMap((a) => a ?? []).map((a) => a.approvalsRequired ?? 0));
    if (needed > 0) known("required-reviews", null);
    else if (approvals.some((a) => a === null)) unread.push("required-reviews");
    else
      known(
        "required-reviews",
        finding(
          "required-reviews",
          pushers === 1 ? "info" : "medium",
          `Changes reach ${branch} without a review`,
          pushers === 1
            ? "Only one person can push, so nobody else can review. Require an approval as soon as a second person joins."
            : "No rule asks for an approval by a second person, so one stolen account or one mistake is enough to change what you ship. Add an approval rule with at least one approval (GitLab Premium).",
          "merge_requests",
        ),
      );
  }

  if (typeof p.onlyAllowMergeIfPipelineSucceeds !== "boolean") unread.push("required-checks");
  else
    known(
      "required-checks",
      p.onlyAllowMergeIfPipelineSucceeds
        ? null
        : finding(
            "required-checks",
            "low",
            `Checks may fail and ${branch} still changes`,
            'Switch on "Pipelines must succeed", so a merge request cannot be merged while tests or scans fail.',
            "merge_requests",
          ),
    );

  if (!members) unread.push("maintainers");
  else {
    const n = members.filter((m) => (m.accessLevel?.integerValue ?? 0) >= MAINTAINER).length;
    known(
      "maintainers",
      n > MAX_MAINTAINERS
        ? finding(
            "maintainers",
            "low",
            `${n} people are maintainer or owner`,
            "Each of them can switch off every protection of this project and read its CI variables. Give most of them Developer instead.",
            "../project_members",
          )
        : null,
    );
  }

  const job = p.ciCdSettings;
  if (typeof job?.inboundJobTokenScopeEnabled !== "boolean") unread.push("job-token");
  else {
    const [open, push] = [!job.inboundJobTokenScopeEnabled, job.pushRepositoryForJobTokenAllowed === true];
    known(
      "job-token",
      open || push
        ? finding(
            "job-token",
            "medium",
            open ? "Pipelines of any project can use their token here" : "Pipelines can push to this repository",
            `${open ? "A job token of every project its user can reach also works on this one. Limit it to projects you list. " : ""}${push ? "A job token can push code, so a hijacked pipeline can change the source. Switch that off." : ""}`.trim(),
            "ci_cd#js-token-access",
          )
        : null,
    );
  }

  // Null: only maintainers may see them. Then an empty list of tokens would mean nothing.
  const vars = !maintainer || p.ciVariables?.pageInfo?.hasNextPage ? null : list(p.ciVariables);
  if (!vars) unread.push("publish-tokens", "variable-exposure");
  else {
    known(
      "publish-tokens",
      publishTokens(
        [...vars, ...(list(p.inheritedCiVariables) ?? [])].map((x) => ({ name: x.key ?? "" })),
        (title, message) => finding("publish-tokens", "medium", title, message, "ci_cd#js-cicd-variables-settings"),
      ),
    );
    const exposed = vars
      .filter((x) => /TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|_KEY$/i.test(x.key ?? "") && (!x.protected || !x.masked))
      .map((x) => `${x.key} (${[!x.protected && "not protected", !x.masked && "not masked"].filter(Boolean).join(", ")})`);
    known(
      "variable-exposure",
      exposed.length
        ? finding(
            "variable-exposure",
            "medium",
            `${exposed.length} secret CI variable(s) are open to every branch or to the log`,
            `${exposed.slice(0, 20).join(", ")}. An unprotected variable is there for pipelines of every branch, so everyone who can push a branch can read it. An unmasked one can end up in a job log. Set both.`,
            "ci_cd#js-cicd-variables-settings",
          )
        : null,
    );
  }

  return { findings, tools, ...(unread.length ? { note: `could not read: ${unread.join(", ")} (most need the Maintainer role in ${at.path}; approvals need GitLab Premium)` } : {}) };
}
