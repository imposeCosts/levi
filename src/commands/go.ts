import { confirm, select } from "@inquirer/prompts";
import { candidates } from "../agents/router.js";
import type { BackendName } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import type { Plan } from "../plan/plan.js";
import { danger, humanSteps, oneLine, sortPlan } from "../report/plain.js";
import { sastBinary } from "../scanners/run.js";
import { headCommit, isDirty, isGitRepo } from "../git/worktree.js";
import { agentBadge, agentTarget } from "../util/agent-ui.js";
import { canAsk } from "../util/ask.js";
import { runUsage } from "../util/events.js";
import { which } from "../util/exec.js";
import { bold, dim, green, log, printLine, quietly, red, yellow } from "../util/log.js";
import { latestRun, resumableRun } from "./autopilot.js";
import { originRepo } from "./dependabot.js";
import { init } from "./init.js";
import { pr } from "./pr.js";
import { secure } from "./secure.js";
import { setup } from "./setup.js";

export interface GoOptions {
  backend?: BackendName;
  budget?: number;
  maxMinutes?: number;
  yes?: boolean;
  /** true: open the draft pull request without asking; false: do not offer it. */
  pr?: boolean;
}

export const GO_BUDGET = 5;
export const GO_MINUTES = 60;

const say = printLine;

/** The main scanners that are switched on and not installed. */
export async function missingScanners(state: ProjectState): Promise<string[]> {
  const cfg = state.config();
  const out: string[] = [];
  if (cfg.scanners.sast !== "off" && !(await sastBinary(cfg))) out.push("opengrep");
  if (cfg.scanners.secrets && !(await which("gitleaks"))) out.push("gitleaks");
  if (cfg.scanners.sca && !(await which("osv-scanner"))) out.push("osv-scanner");
  return out;
}

type Exposure = "internet" | "internal" | "local-cli" | "unknown";
const askExposure = () =>
  select<Exposure>({
    message: "Can anyone on the internet open this app?",
    choices: [
      { name: "Yes, or it will be soon", value: "internet" },
      { name: "No, only people in my company or home network", value: "internal" },
      { name: "No, it only runs on a computer, like a tool", value: "local-cli" },
      { name: "I don't know", value: "unknown" },
    ],
  });

/** The plan, sorted for a person. */
export function showPlan(plan: Plan): void {
  const s = sortPlan(plan);
  const list = (title: string, items: Plan["items"], steps: boolean) => {
    if (!items.length) return;
    say(`\n${bold(title)}`);
    for (const i of items) {
      say(`  • ${oneLine(i.title)}\n    ${danger(i, plan.context.refs)}`);
      if (steps) humanSteps(i, plan).forEach((t, n) => say(`    ${n + 1}. ${t}`));
    }
  };
  list(red("Fix now: levi does this"), s.now, false);
  list(yellow("Can wait: levi does this too, if there is time"), s.later, false);
  list("Needs you", s.you, true);
}

/** `levi go`: check, fix and offer a draft pull request, for people who do not work in security. */
export async function go(root: string, o: GoOptions, tty = canAsk()): Promise<number> {
  if (!tty && !o.yes) throw new Error("levi go asks a few questions, so it needs a terminal (or --yes)");
  if (!(await isGitRepo(root)))
    throw new Error(
      "levi keeps your app safe by working on a copy, and needs git for that. In your app's folder: put files with passwords (such as .env) in .gitignore, run `git init`, then `git add -A` and `git commit -m start`. Or ask your coding assistant to do it",
    );
  if (!(await headCommit(root))) throw new Error("nothing is saved in git yet: put files with passwords (such as .env) in .gitignore, then run `git add -A` and `git commit -m start`");
  const budget = o.budget ?? GO_BUDGET;
  const maxMinutes = o.maxMinutes ?? GO_MINUTES;
  if (!(budget > 0) || !(maxMinutes > 0)) throw new Error("--budget and --max-minutes must be more than 0");

  const state = new ProjectState(root);
  const agent = o.backend ?? (await candidates("fix", state.config()))[0];
  if (!agent)
    throw new Error(
      "levi needs an AI assistant that can write code. The simplest is Claude Code: install it from https://claude.com/claude-code, run `claude` once to log in, then run `levi go` again",
    );
  const missing = await missingScanners(state);
  const unfinished = state.exists() ? resumableRun(state) : null;

  // 1. Say what will happen, and ask once.
  say(`${bold("levi looks for security problems in this app and fixes what it can.")}\n`);
  say(`  • Your files stay as they are: fixes go to a separate copy, and you decide what happens with them.`);
  if (missing.length) say(`  • First it installs free checking tools: ${missing.join(", ")}.`);
  say(`  • ${agentBadge(agent)} reads your code to do the work. Your code goes to: ${agentTarget(agent, state.config()).where}.`);
  say(`  • It starts no new fixes after about $${budget} or ${maxMinutes} minutes of fixing. The check before that comes on top.`);
  say(dim(`    Not every assistant tells levi what it costs, and with a monthly plan the amount is only an estimate.`));
  if (await isDirty(root)) say(yellow(`  • Some of your changes are not saved in git. They are checked, but the fixes will not include them. Better: commit first.`));
  if (unfinished) say(`  • It continues where it stopped last time.`);
  say("");
  if (!o.yes && !(await confirm({ message: "Start?", default: true }))) return 0;

  if (missing.length && (await quietly(() => setup(root, { yes: true, tools: missing }))) !== 0)
    say(yellow("Some checking tools could not be installed, so some problems may be missed. `levi setup` shows why."));

  // 2. Set up. Later runs only ask what is still unknown.
  const known = state.exists() && state.project().exposure !== "unknown";
  const exposure = known || !tty ? undefined : await askExposure();
  if (!state.exists()) {
    say("Getting to know your app. This can take a few minutes.");
    await quietly(() => init(root, { mode: "auto", backend: o.backend, ...(exposure && exposure !== "unknown" ? { exposure } : {}) }));
  } else if (exposure && exposure !== "unknown") state.saveProject({ ...state.project(), exposure, exposureEvidence: ["stated by the owner"] });

  // 3. Check, show, fix.
  let plan: Plan | undefined;
  const common = { backend: o.backend, interview: false, pr: false, yes: true, budget, maxMinutes };
  if (unfinished) await quietly(() => secure(root, { ...common, resume: true }));
  else {
    say("Looking for problems.");
    await quietly(() => secure(root, { ...common, onPlan: (p) => (plan = p) }));
    if (!plan) throw new Error("the check did not finish: `levi logs latest` shows what happened");
    const skipped = plan.context.stats.scannersSkipped.length;
    if (!plan.items.length) {
      say(
        `\n${green("✓")} levi found nothing to fix.${skipped ? " Some checks could not run: `levi doctor` shows which." : ""}\n  No check finds everything. Run \`levi go\` again when your app has changed.`,
      );
      return 0;
    }
    showPlan(plan);
    if (skipped) say(yellow("\nSome checks could not run, so there may be more: `levi doctor` shows which."));
    const s = sortPlan(plan);
    if (!s.now.length && !s.later.length) {
      say("\nThere is nothing levi can fix by itself. The steps above are for you.");
      return 2;
    }
    say(`\n${bold("Fixing, on a separate copy.")} You can leave this running.`);
    await quietly(() => secure(root, { ...common, apply: true, budget: budget + (runUsage().cost_usd ?? 0) }));
  }

  // 4. What came of it.
  const run = latestRun(state);
  if (!run) throw new Error("the fixes did not start: `levi logs latest` shows what happened");
  const items = Object.values(run.items);
  const committed = items.reduce((n, i) => n + i.commits, 0);
  say(`\n${bold("Result")}`);
  for (const i of items) {
    const [mark, word] =
      i.outcome === "done"
        ? [green("✓"), "fixed"]
        : i.outcome === "partial"
          ? [yellow("◐"), "partly fixed"]
          : i.outcome === "by-hand"
            ? ["·", "needs you, see above"]
            : i.outcome === "skipped"
              ? ["·", "nothing had to change"]
              : [red("✗"), "not fixed: no safe fix was found"];
    say(`  ${mark} ${oneLine(i.title)}: ${word}`);
  }
  const cost = runUsage().cost_usd;
  if (cost !== undefined) say(dim(`  The assistant reported about $${cost.toFixed(2)}.`));
  if (run.stopped) {
    say(`\nlevi stopped at the limit you saw at the start. Run \`levi go\` again to continue.`);
    return 1;
  }
  if (!committed) {
    say("\nNothing was changed. Ask `levi chat` for help with what is left.");
    return 1;
  }
  if (!state.config().fix.testCommand?.length) say(yellow("\nYour app has no automatic tests, so levi could not check that everything still works. Try the app with the fixes before you use them."));
  else say("\nTry the app with the fixes before you use them, also when its tests passed.");

  // 5. Offer to share it.
  const branch = run.worktree.branch;
  const byHand = () => say(`The fixes are on the branch ${bold(branch)}. To use them: git merge ${branch}. To see them first: git log -p ${run.worktree.base.slice(0, 10)}..${branch}`);
  const canPr = o.pr !== false && (o.pr || tty) && !!(await which("gh")) && !!(await originRepo(root));
  if (!canPr) {
    byHand();
    return 0;
  }
  say("\nlevi can put the fixes on GitHub as a proposal (a draft pull request). Your app changes only when you press Merge there.\n");
  try {
    if ((await pr(root, branch, { yes: o.pr === true }, tty)) === 0) say(`Not merged yet: the branch is ${branch}.`);
  } catch (e) {
    log.warn(`could not open the pull request: ${(e as Error).message}`);
    byHand();
  }
  return 0;
}
