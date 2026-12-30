import { existsSync } from "node:fs";
import { SEVERITY_ORDER } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { git } from "../git/clones.js";
import { headCommit } from "../git/worktree.js";
import { openFindings } from "../triage/ledger.js";
import { bold, dim, log } from "../util/log.js";
import { countBySeverity, resumableRun } from "./autopilot.js";

/** levi's branches that are not merged into the current one, newest first. */
export async function waitingBranches(root: string, prefix: string): Promise<Array<{ branch: string; commits: number }>> {
  if (!(await headCommit(root))) return [];
  const names = (await git(root, ["for-each-ref", "--no-merged=HEAD", "--sort=-committerdate", "--format=%(refname:lstrip=2)", "refs/heads"])).split("\n").filter((b) => b && b.startsWith(prefix));
  return Promise.all(names.map(async (branch) => ({ branch, commits: Number(await git(root, ["rev-list", "--count", `HEAD..refs/heads/${branch}`])) })));
}

/** `levi status`: what is open, what waits and what to do next. Reads only. */
export async function status(root: string, o: { json?: boolean }): Promise<number> {
  const state = new ProjectState(root);
  const setUp = state.exists();
  const prefix = state.config().output.branchPrefix;
  const ledger = state.ledger();
  const scanned = existsSync(state.ledgerFile) ? ledger.updatedAt : null;
  const open = countBySeverity(openFindings(ledger));
  const total = SEVERITY_ORDER.reduce((n, s) => n + open[s], 0);
  const branches = await waitingBranches(root, prefix);
  const unfinished = setUp ? resumableRun(state) : null;
  const next = !setUp ? "levi go" : unfinished ? "levi secure --apply --resume" : branches.length ? `levi pr ${branches[0]!.branch}` : total ? "levi secure --apply" : "levi scan";
  if (o.json) {
    console.log(
      JSON.stringify(
        { setUp, lastScan: scanned, open: { total, ...open }, branches, unfinished: unfinished ? { branch: unfinished.worktree.branch, why: unfinished.stopped ?? "interrupted" } : null, next },
        null,
        2,
      ),
    );
    return 0;
  }
  if (!setUp) log.info("levi has not looked at this project yet.");
  else {
    log.info(
      total
        ? `${bold(`${total} open`)}: ${[...SEVERITY_ORDER]
            .reverse()
            .filter((s) => open[s])
            .map((s) => `${open[s]} ${s}`)
            .join(", ")}`
        : "No open findings.",
    );
    log.info(dim(scanned ? `last scan: ${scanned.slice(0, 16).replace("T", " ")} UTC` : "no scan has recorded anything yet"));
  }
  for (const b of branches) log.info(`waiting for you: ${bold(b.branch)} (${b.commits} commit${b.commits === 1 ? "" : "s"})`);
  if (unfinished) log.info(`not finished: ${unfinished.worktree.branch} (${unfinished.stopped ?? "interrupted"})`);
  log.info(`\nNext: ${bold(next)}`);
  return 0;
}
