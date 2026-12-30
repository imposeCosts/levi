import path from "node:path";
import { confirm } from "@inquirer/prompts";
import { ProjectState } from "../config/state.js";
import { git, NET } from "../git/clones.js";
import { canAsk } from "../util/ask.js";
import { run, which } from "../util/exec.js";
import { bold, log } from "../util/log.js";
import { forgetRuns } from "./autopilot.js";
import { pick } from "./pr.js";

/** `levi undo`: delete one of levi's branches here and close its pull request, after asking. */
export async function undo(root: string, named: string | undefined, o: { yes?: boolean }, tty = canAsk()): Promise<number> {
  const state = new ProjectState(root);
  const prefix = state.config().output.branchPrefix;
  const branch = await pick(root, named, prefix, tty);
  if (!prefix || !branch.startsWith(prefix)) throw new Error(`levi only removes its own branches (${prefix || "output.branchPrefix is empty, so it cannot tell which"}…)`);
  if ((await git(root, ["symbolic-ref", "--short", "-q", "HEAD"]).catch(() => "")) === branch) throw new Error(`you are on ${branch}: switch to another branch first`);
  const tip = await git(root, ["rev-parse", "--verify", `refs/heads/${branch}^{commit}`]);
  const commits = await git(root, ["log", "--format=%h %an: %s", "-n", "30", `HEAD..refs/heads/${branch}`]);

  // A copy of the files levi left behind. One of your own is not touched.
  const trees = (await git(root, ["worktree", "list", "--porcelain", "-z"])).split("\0\0").map((t) => t.split("\0"));
  const tree = trees
    .find((t) => t.includes(`branch refs/heads/${branch}`))
    ?.find((l) => l.startsWith("worktree "))
    ?.slice("worktree ".length);
  if (tree) {
    const cfg = state.config().fix.worktreeDir;
    const home = cfg ? path.resolve(root, cfg) : path.join(state.workDir, "worktrees");
    if (path.dirname(tree) !== home) throw new Error(`${branch} is checked out in ${tree}: remove that worktree first`);
    const left = await git(tree, ["status", "--porcelain"]);
    if (left) throw new Error(`${tree} holds changes that are not committed: look at them, then run \`git worktree remove --force\` on it yourself`);
  }

  let open: Array<{ number: number; url: string }> = [];
  if ((await which("gh")) && (await git(root, ["remote"]))) {
    const r = await run("gh", ["pr", "list", "--head", branch, "--state", "open", "--json", "number,url"], { cwd: root, timeoutMs: 60_000, ...NET });
    try {
      if (r.exitCode !== 0) throw new Error();
      open = JSON.parse(r.stdout) as typeof open;
    } catch {
      log.warn("could not ask GitHub whether this branch has an open pull request");
    }
  }

  log.info(`${bold(branch)}\n${commits || "(no commits that you do not have)"}\n${open.map((p) => `open pull request: ${p.url}\n`).join("")}`);
  if (!o.yes) {
    if (!tty) throw new Error("nothing was removed: add --yes to do it without a question");
    if (!(await confirm({ message: `Delete this branch here${open.length ? " and close its pull request" : ""}?`, default: false }))) return 0;
  }
  let failed = 0;
  for (const p of open) {
    const r = await run("gh", ["pr", "close", String(Number(p.number))], { cwd: root, timeoutMs: 60_000, ...NET });
    if (r.exitCode === 0) log.ok(`closed ${p.url}; its branch is still on GitHub`);
    else {
      failed++;
      log.warn(`could not close ${p.url}: ${r.stderr.trim().slice(0, 200)}`);
    }
  }
  if (tree) await git(root, ["worktree", "remove", tree]);
  await git(root, ["branch", "-D", "--", branch]);
  forgetRuns(state, branch);
  log.ok(`deleted ${branch}. To get it back: git branch ${branch} ${tip.slice(0, 12)}`);
  return failed ? 1 : 0;
}
