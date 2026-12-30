import { confirm, select } from "@inquirer/prompts";
import { ProjectState } from "../config/state.js";
import { fetchBranch, git } from "../git/clones.js";
import { defaultBranch, prBody, subjects, validBranchName } from "../git/pr.js";
import { existing, objection, openDraftPr } from "../git/pull-request.js";
import { isGitRepo } from "../git/worktree.js";
import { canAsk } from "../util/ask.js";
import { which } from "../util/exec.js";
import { bold, log } from "../util/log.js";

export interface PrOptions {
  base?: string;
  title?: string;
  /** Push only if the branch is at this commit: somebody has approved that one. */
  approve?: string;
  yes?: boolean;
  /** Open a new one also when one was closed or merged, or another open one fixes the same. */
  new?: boolean;
}

/** The named branch, else the current one if levi made it, else levi's only one, else ask. */
export async function pick(root: string, named: string | undefined, prefix: string, tty: boolean): Promise<string> {
  const all = (await git(root, ["for-each-ref", "--sort=-committerdate", "--format=%(refname:lstrip=2)", "refs/heads"])).split("\n").filter(Boolean);
  if (named) {
    if (!all.includes(named)) throw new Error(`there is no local branch "${named}"`);
    return named;
  }
  const mine = all.filter((b) => b.startsWith(prefix));
  const current = await git(root, ["symbolic-ref", "--short", "-q", "HEAD"]).catch(() => "");
  if (mine.includes(current)) return current;
  if (!mine.length) throw new Error(`no branch starts with "${prefix}": run \`levi fix\` first, or name a branch`);
  if (mine.length === 1) return mine[0]!;
  if (!tty) throw new Error(`several branches could be meant, name one: ${mine.slice(0, 10).join(", ")}`);
  return select({ message: "Which branch?", choices: mine.map((b) => ({ name: b, value: b })) });
}

/** `levi pr`: push a branch that is already there and open a draft pull request. Never merges. */
export async function pr(root: string, named: string | undefined, o: PrOptions, tty = canAsk()): Promise<number> {
  if (!(await isGitRepo(root))) throw new Error(`${root} is not a git repository`);
  if (!(await which("gh"))) throw new Error("gh is not installed: levi opens pull requests with your gh login (https://cli.github.com)");
  const state = new ProjectState(root);
  const branch = await pick(root, named, state.config().output.branchPrefix, tty);
  const target = o.base ?? (await defaultBranch(root));
  if (!(await validBranchName(target))) throw new Error(`"${target}" is not a branch name`);
  if (branch === target) throw new Error(`"${branch}" is the branch to merge into: name another one`);

  const base = await git(root, ["merge-base", await fetchBranch(root, target), `refs/heads/${branch}`]).catch((e: Error) => {
    throw new Error(`cannot compare ${branch} with ${target}: ${e.message}`);
  });
  const commits = await subjects(root, base, branch);
  if (!commits.length) throw new Error(`${branch} has no commits that ${target} does not have`);
  const title = (o.title ?? (commits.length === 1 ? commits[0]! : `${commits[0]} (+${commits.length - 1} more)`)).slice(0, 200);
  const findings = state.exists() ? state.ledger().findings : [];
  const body = await prBody(root, base, branch, [], findings);

  // What is there already? Asked before anything else, so that nothing is pushed twice.
  const tip = await git(root, ["rev-parse", "--verify", `refs/heads/${branch}`]);
  const there = await existing(root, branch, base, target);
  const own = there.own?.state === "OPEN" ? there.own : null;
  if (own?.headRefOid === tip) {
    log.ok(`already open, with every commit of ${branch}: ${own.url}`);
    return 0;
  }
  const why = o.new ? null : objection(there, tip);
  if (why && there.own?.state === "MERGED" && there.own.headRefOid === tip) {
    log.ok(why);
    return 0;
  }
  if (why && (o.yes || o.approve !== undefined || !tty)) throw new Error(`nothing was pushed: ${why}. Add --new to open one anyway`);
  if (why) log.warn(why);
  else if (there.own?.state === "MERGED") log.info(`${there.own.url} from this branch was merged; it has new commits since`);
  const into = own || o.new ? null : there.update;
  if (into && !into.commit) {
    log.ok(`already open, with all of this: ${await openDraftPr(root, { branch, title, body, since: base, base: target, found: there })}`);
    return 0;
  }
  if (into)
    log.info(
      `${into.pull.url} is open and fixes the same: it is updated, instead of opening another one${into.how === "merged" ? ". Its own fixes stay, and the combination is not tested yet" : into.how === "superset" ? `. ${branch} fixes everything in it, so its version of the fixes takes over` : ""}`,
    );
  for (const s of there.same) if (s.pull !== into?.pull && !why?.includes(s.pull.url)) log.warn(`${s.pull.url} is open and has ${s.fixes} of these fixes too`);
  if (own && own.baseRefName !== target) log.warn(`${own.url} goes into ${own.baseRefName}, not ${target}: levi does not change that`);

  // Every commit is shown: a branch can also carry commits of yours that were never pushed.
  log.info(`${bold(title)}\n${branch} → ${into ? `${into.pull.headRefName} → ` : ""}${target}\n\n${body}\n`);
  if (o.approve !== undefined) {
    if (tip !== o.approve.toLowerCase()) throw new Error(`nothing was pushed: ${branch} is not at the commit that was approved (all 40 characters are needed)`);
  } else if (!o.yes) {
    if (!tty) throw new Error("nothing was pushed: add --yes to push without a question");
    if (
      !(await confirm({
        message: into
          ? `Push the fixes of ${branch} to ${into.pull.headRefName} and update ${into.pull.url}?`
          : own
            ? `Push the new commits of ${branch} to ${own.url} and update levi's part of its description?`
            : `Push ${branch} to origin and open a ${why ? "new " : ""}draft pull request${why ? " anyway" : ""}?`,
        default: false,
      }))
    ) {
      log.info("nothing was pushed");
      return 0;
    }
  }
  log.ok(`${own || into ? "updated" : "draft PR"}: ${await openDraftPr(root, { branch, title, body, since: base, base: target, findings, found: there, anyway: true, separate: o.new })}`);
  return 0;
}
