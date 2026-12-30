import path from "node:path";
import { ProjectState } from "../config/state.js";
import { ensureTrust } from "../config/user.js";
import type { Plan } from "../plan/plan.js";
import { runUsage } from "../util/events.js";
import { bold, dim, log } from "../util/log.js";
import { budgetStop, resumableRun } from "./autopilot.js";
import type { SecureOptions } from "./secure.js";
import { canAsk } from "../util/ask.js";

/**
 * `levi secure` in a folder that is no repository but holds some (~/projects): the whole command
 * once per repository, one after the other. Each has its own .levi/, threat model, plan and branch,
 * so nothing found in one repository decides what happens in another.
 */
export async function secureFolder(root: string, repos: string[], opts: SecureOptions, secure: (root: string, o: SecureOptions) => Promise<number>): Promise<number> {
  if (opts.plan) throw new Error("--plan belongs to one repository: run it there, or with `levi -C <repository> secure --apply --plan <file>`");
  const chosen = await choose(root, repos, opts);
  if (chosen.length === 0) {
    log.info("no repository chosen: nothing was checked");
    return 0;
  }

  const started = Date.now();
  const results: Array<{ repo: string; plan?: Plan; outcome: string; code: number }> = [];
  for (const [i, repo] of chosen.entries()) {
    const why = opts.apply || opts.resume ? budgetStop(opts, started, runUsage().cost_usd) : null;
    if (why) {
      log.warn(`stopping: ${why}`);
      for (const r of chosen.slice(i)) results.push({ repo: r, outcome: `not started: ${why}`, code: 1 });
      break;
    }
    log.info(bold(`\n━━━━ ${i + 1}/${chosen.length} ${JSON.stringify(repo)} ━━━━`));
    const dir = path.join(root, repo);
    let plan: Plan | undefined;
    try {
      const state = new ProjectState(dir);
      if (state.exists()) await ensureTrust(dir, state.repoConfigRaw(), { trustAll: opts.trustAll, tty: canAsk() });
      const code = await secure(dir, {
        ...opts,
        json: false,
        repo: undefined,
        // Five interviews in a row help nobody: the profile comes from the code, `levi init` confirms it.
        interview: false,
        // The budget counts the whole run already; the time has to be shared out.
        maxMinutes: opts.maxMinutes === undefined ? undefined : opts.maxMinutes - (Date.now() - started) / 60_000,
        onPlan: (p) => (plan = p),
      });
      const items = plan ? `${plan.items.length} plan item${plan.items.length === 1 ? "" : "s"}` : "";
      results.push({ repo, plan, code, outcome: [items, code === 0 ? "" : "nothing was committed, or stopped early"].filter(Boolean).join(" · ") || "done" });
    } catch (e) {
      // Ctrl-C at a question ends the whole run, not only this repository.
      if ((e as Error).name === "ExitPromptError") throw e;
      log.error((e as Error).message);
      results.push({ repo, plan, code: 1, outcome: `failed: ${(e as Error).message.split("\n")[0]}` });
    }
  }

  if (opts.json)
    console.log(
      JSON.stringify(
        results.map(({ repo, plan, outcome }) => ({ repo, outcome, plan: plan ?? null })),
        null,
        2,
      ),
    );
  log.info(bold("\n━━━━ all repositories ━━━━\n"));
  for (const r of results) log.info(`${r.code === 0 ? "✓" : "✗"} ${bold(JSON.stringify(r.repo))} ${dim(r.outcome)}`);
  log.info(dim("\nEach plan is in the reports folder of its repository's .levi/. Run the commands of a plan inside that repository."));
  if (!opts.apply && !opts.resume) log.info(dim("Run `levi secure --apply` here to carry the plans out, on a branch in each repository, without checking again."));
  return results.some((r) => r.code !== 0) ? 1 : 0;
}

async function choose(root: string, repos: string[], opts: SecureOptions): Promise<string[]> {
  if (opts.repo?.length) {
    const wanted = [...new Set(opts.repo.map((r) => path.relative(root, path.resolve(root, r)).split(path.sep).join("/")))];
    const unknown = wanted.filter((r) => !repos.includes(r));
    if (unknown.length) throw new Error(`--repo: no repository ${unknown.map((r) => JSON.stringify(r)).join(", ")} here (there are: ${list(repos)})`);
    return wanted;
  }
  if (opts.resume) {
    const stopped = repos.filter((r) => {
      const state = new ProjectState(path.join(root, r));
      return state.exists() && resumableRun(state) !== null;
    });
    if (!stopped.length) throw new Error("no stopped `levi secure --apply` run to resume in any repository here");
    return stopped;
  }
  if (opts.yes) return repos;
  if (!canAsk()) throw new Error(`this folder holds ${repos.length} repositories (${list(repos)}); each is checked separately, with its own agent cost. Choose with --repo <dir...>, or --yes for all`);
  const { checkbox } = await import("@inquirer/prompts");
  return checkbox({
    message: "Which repositories? Each is checked separately, with its own agent cost, .levi/ folder and plan",
    choices: repos.map((r) => ({ name: JSON.stringify(r).slice(1, -1), value: r, checked: true })),
    pageSize: 15,
  });
}

const list = (repos: string[]) =>
  `${repos
    .slice(0, 8)
    .map((r) => JSON.stringify(r))
    .join(", ")}${repos.length > 8 ? ", …" : ""}`;
