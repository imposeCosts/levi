import { z } from "zod";
import type { LedgerEntry } from "../config/schema.js";
import { run, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { fetchBranch, git } from "./clones.js";
import { block, checksIn, fixIds, idsIn, isOurs, prBody, validBranchName, withBlock } from "./pr.js";

/** Pull requests on GitHub, with the user's gh login. levi opens and updates drafts; it never merges. */

const GH_ENV = ["GH_TOKEN", "GITHUB_TOKEN"];
const Pull = z.object({
  number: z.number().int(),
  url: z.string().regex(/^https:\/\/\S+$/),
  state: z.enum(["OPEN", "CLOSED", "MERGED"]),
  headRefName: z.string(),
  headRefOid: z.string(),
  baseRefName: z.string(),
  body: z.string().catch(""),
  headRepositoryOwner: z.object({ login: z.string() }).nullish().catch(null),
});
export type Pull = z.infer<typeof Pull>;

/** How the commits of a branch get into a pull request that is open already. */
export interface Update {
  pull: Pull;
  /** The commit to push to its branch; null: it has everything already. */
  commit: string | null;
  /** superset: the branch fixes all of it and replaces its content. merged: git combined the two. */
  how: "ahead" | "superset" | "merged" | "included";
}

export interface Existing {
  /** The newest pull request from this branch: an open one before a merged or closed one. */
  own: Pull | null;
  /** Open ones from other branches of yours that fix the same, and how much of it. */
  same: Array<{ pull: Pull; fixes: number }>;
  /** The one of `same` that these commits can go into. */
  update: Update | null;
  ids: string[];
}

async function list(cwd: string, args: string[]): Promise<Pull[]> {
  const r = await run("gh", ["pr", "list", ...args, "--limit", "100", "--json", Object.keys(Pull.shape).join(",")], { cwd, timeoutMs: 60_000, keepEnv: GH_ENV });
  if (r.exitCode !== 0) throw new Error(`cannot ask GitHub which pull requests exist: ${r.stderr.trim().split("\n")[0]?.slice(0, 300) || `gh exit ${r.exitCode}`}`);
  let all: Pull[];
  try {
    all = z.array(Pull).parse(JSON.parse(r.stdout || "[]"));
  } catch {
    throw new Error("cannot ask GitHub which pull requests exist: gh gave an answer levi cannot read");
  }
  // Anyone can open a pull request from a fork, with any branch name and text: only those of origin's owner count.
  const url = (await run("git", ["config", "--get", "remote.origin.url"], { cwd, timeoutMs: 10_000 })).stdout.trim();
  const owner = /[:/]([^/:]+)\/[^/]+\/?$/.exec(url)?.[1]?.toLowerCase();
  return owner ? all.filter((p) => p.headRepositoryOwner?.login.toLowerCase() === owner) : [];
}

/**
 * The commit that brings `tip` into the pull request `pull`, whose branch is at `head`. It always
 * comes after `head`, so it is pushed without force and what was there stays in the history.
 */
async function combine(cwd: string, pull: Pull, head: string, tip: string, covers: boolean, branch: string): Promise<Update | null> {
  const before = async (a: string, b: string) => (await run("git", ["merge-base", "--is-ancestor", a, b], { cwd, timeoutMs: 60_000 })).exitCode === 0;
  if (await before(tip, head)) return { pull, commit: null, how: "included" };
  if (await before(head, tip)) return { pull, commit: tip, how: "ahead" };
  const treeOf = (c: string) => git(cwd, ["rev-parse", "--verify", `${c}^{tree}`]);
  let tree: string;
  if (covers) tree = await treeOf(tip);
  else {
    const m = await run("git", ["merge-tree", "--write-tree", head, tip], { cwd, timeoutMs: 120_000 });
    tree = m.stdout.trim().split("\n")[0] ?? "";
    if (m.exitCode !== 0 || !/^[0-9a-f]{40,64}$/.test(tree)) return null; // a conflict: for a person
  }
  if (tree === (await treeOf(head))) return { pull, commit: null, how: "included" };
  const commit = await git(cwd, [
    "-c",
    "user.name=levi",
    "-c",
    "user.email=levi@localhost",
    "commit-tree",
    tree,
    "-p",
    head,
    "-p",
    tip,
    "-m",
    `levi: ${covers ? "replace with" : "add"} the fixes of ${branch}`,
  ]);
  return { pull, commit, how: covers ? "superset" : "merged" };
}

/** `target`: the branch to merge into, when the caller knows it. */
export async function existing(cwd: string, branch: string, base: string, target?: string): Promise<Existing> {
  if (!(await which("gh"))) throw new Error("gh is not installed");
  const [mine, open, { ids }] = await Promise.all([list(cwd, ["--head", branch, "--state", "all"]), list(cwd, ["--state", "open"]), fixIds(cwd, base, branch)]);
  const from = mine.filter((p) => p.headRefName === branch).sort((a, b) => Number(b.state === "OPEN") - Number(a.state === "OPEN") || b.number - a.number);
  const out: Existing = { own: from[0] ?? null, same: [], update: null, ids };
  if (!ids.length) return out;

  // What a pull request fixes is read from its commits: its text can be old, or changed by hand.
  const tip = await git(cwd, ["rev-parse", "--verify", `refs/heads/${branch}`]);
  const seen: Array<{ pull: Pull; fixes: number; head: string; covers: boolean }> = [];
  for (const pull of open.filter((p) => p.headRefName !== branch && (isOurs(p.body) || p.headRefName.startsWith("levi/"))).slice(0, 30)) {
    try {
      if (!(await validBranchName(pull.headRefName)) || !(await validBranchName(pull.baseRefName))) continue;
      const into = await fetchBranch(cwd, pull.baseRefName);
      const head = await fetchBranch(cwd, pull.headRefName);
      const start = await git(cwd, ["merge-base", into, head]);
      const its = await fixIds(cwd, start, head);
      const fixes = its.ids.filter((i) => ids.includes(i)).length;
      if (!fixes) continue;
      const others = (await git(cwd, ["log", "--format=%ae", `${start}..${head}`])).split("\n").some((a) => a && a !== "levi@localhost");
      // Its content may be replaced only when all of it is levi's, and fixed on the new branch too.
      seen.push({ pull, fixes, head, covers: !others && !its.unknown && its.ids.every((i) => ids.includes(i)) });
    } catch (e) {
      log.debug(`${pull.url}: ${(e as Error).message}`);
    }
  }
  seen.sort((a, b) => b.fixes - a.fixes || a.pull.number - b.pull.number);
  out.same = seen.map(({ pull, fixes }) => ({ pull, fixes }));
  for (const s of seen) {
    if (target && s.pull.baseRefName !== target) continue;
    out.update = await combine(cwd, s.pull, s.head, tip, s.covers, branch);
    if (out.update) break;
  }
  return out;
}

/** Findings that an open pull request of yours fixes already, by the ids of git/pr.ts. Best effort: {} when GitHub cannot be asked. */
export async function inOpenPulls(cwd: string): Promise<Map<string, Pull>> {
  try {
    if (!(await which("gh"))) return new Map();
    return new Map((await list(cwd, ["--state", "open"])).flatMap((p) => idsIn(p.body).map((i) => [i, p] as const)));
  } catch (e) {
    log.debug((e as Error).message);
    return new Map();
  }
}

/** Why no pull request should be opened, unless somebody says otherwise. */
export function objection(e: Existing, tip: string): string | null {
  if (e.own?.state === "OPEN") return null;
  if (e.own?.state === "CLOSED") return `${e.own.url} from this branch was closed without merging`;
  if (e.own?.state === "MERGED" && e.own.headRefOid === tip) return `${e.own.url} has merged this branch already`;
  if (e.update) return null;
  const all = e.ids.length ? e.same.find((s) => s.fixes === new Set(e.ids).size) : undefined;
  return all ? `${all.pull.url} is open and fixes the same, and the two branches cannot be combined without a person` : null;
}

export interface NewPull {
  branch: string;
  title: string;
  body: string;
  /** Commit the branch started from. */
  since: string;
  /** Branch to merge into; default: the repository's default branch. */
  base?: string;
  /** For the description, when two branches are combined. */
  findings?: LedgerEntry[];
  /** Open one although `objection` has a reason not to. */
  anyway?: boolean;
  /** Open a new one also when another open one could take these commits. */
  separate?: boolean;
  /** What `existing` said, when somebody has agreed to exactly that. */
  found?: Existing;
}

const NET = { timeoutMs: 120_000, keepEnv: GH_ENV };

async function push(cwd: string, from: string, to: string): Promise<void> {
  const r = await run("git", ["push", ...(from.startsWith("refs/") ? ["-u"] : []), "origin", `${from}:refs/heads/${to}`], { ...NET, cwd, keepEnv: [...GH_ENV, "SSH_AUTH_SOCK"] });
  if (r.exitCode !== 0) throw new Error(`git push failed: ${r.stderr}`);
}

/** Replaces levi's part of the description, and nothing around it. */
async function describe(cwd: string, pull: Pull, body: string): Promise<void> {
  const next = withBlock(pull.body, body);
  if (next === null) return log.info(`  the description of ${pull.url} is not levi's: left as it is`);
  if (next === pull.body) return;
  const r = await run("gh", ["pr", "edit", String(pull.number), "--body", next], { ...NET, cwd });
  if (r.exitCode !== 0) log.warn(`the commits are pushed, but the description was not updated: ${r.stderr.trim().split("\n")[0]}`);
}

/** For `levi next`: this commit of the branch is in that pull request, which has another branch. */
const SHARED = (branch: string) => `branch.${branch}.levi-pull`;
export async function sharedAs(cwd: string, branch: string, tip: string): Promise<string | null> {
  const [at, url] = (await run("git", ["config", "--local", "--get", SHARED(branch)], { cwd, timeoutMs: 10_000 })).stdout.trim().split(" ");
  return at === tip && url ? url : null;
}

/**
 * Pushes the branch and opens a draft. A pull request that is open already gets the commits and
 * levi's part of its description instead: the one from this branch, or another one of yours that
 * fixes the same. Throws, before anything is pushed, when there is a reason not to open one.
 */
export async function openDraftPr(cwd: string, p: NewPull): Promise<string> {
  const e = p.found ?? (await existing(cwd, p.branch, p.since, p.base));
  const tip = await git(cwd, ["rev-parse", "--verify", `refs/heads/${p.branch}`]);
  const why = p.anyway ? null : objection(e, tip);
  if (why) throw new Error(`${why}; nothing was pushed (\`levi pr ${p.branch} --new\` opens one anyway)`);

  const u = e.own?.state === "OPEN" || p.separate ? null : e.update;
  if (u) {
    if (u.commit) {
      await push(cwd, u.commit, u.pull.headRefName);
      const start = await git(cwd, ["merge-base", `refs/remotes/origin/${u.pull.baseRefName}`, u.commit]);
      const notes = ["levi combined two of its branches with a git merge. **The combination was not tested**: let CI run, or run the tests yourself.", checksIn(u.pull.body), checksIn(p.body)].filter(
        Boolean,
      );
      const body = u.how === "merged" ? await prBody(cwd, start, u.commit, notes, p.findings) : p.body;
      await describe(cwd, u.pull, block(body, (await fixIds(cwd, start, u.commit)).ids));
      log.info(`  ${u.pull.url} was open for the same: it has the new commits now, and no second one was opened`);
    } else log.info(`  ${u.pull.url} is open and has all of this already: nothing was pushed`);
    await git(cwd, ["config", "--local", SHARED(p.branch), `${tip} ${u.pull.url}`]).catch((x: Error) => log.debug(x.message));
    return u.pull.url;
  }

  const overlap = e.same.length
    ? `\n\n## Overlap\n\n${e.same
        .slice(0, 5)
        .map((s) => `- ${s.pull.url} is open and has ${s.fixes} of these fixes too.`)
        .join("\n")}`
    : "";
  const body = block(p.body + overlap, e.ids);
  await push(cwd, `refs/heads/${p.branch}`, p.branch);
  if (e.own?.state === "OPEN") {
    await describe(cwd, e.own, body);
    return e.own.url;
  }
  const pr = await run("gh", ["pr", "create", "--draft", "--title", p.title, "--body", body, "--head", p.branch, ...(p.base ? ["--base", p.base] : [])], { ...NET, cwd });
  const open = pr.exitCode !== 0 && /already exists:\s*(https:\/\/\S+)/.exec(pr.stderr)?.[1];
  if (open) return open;
  // An error message, not SQL.
  // nosemgrep: tainted-sql-string
  if (pr.exitCode !== 0) throw new Error(`gh pr create failed: ${pr.stderr}`);
  return pr.stdout.trim();
}
