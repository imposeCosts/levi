import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { actionableItems, applyPlan, hasWork, planWasRun, resumableRun } from "./autopilot.js";
import path from "node:path";
import { backendFor } from "../agents/router.js";
import { extractJson } from "../agents/parse.js";
import { BASE, threatContext } from "../agents/prompts.js";
import type { BackendName, Severity } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { analyzeCi } from "../detect/cicd.js";
import { isTrusted, trustValue } from "../config/user.js";
import { headCommit, runStamp } from "../git/worktree.js";
import { nestedRepos } from "../util/gitignore.js";
import { AgentPlan, buildContext, finalizePlan, type Plan, planId, type PlanInput, planPrompt, planSystem, renderPlan } from "../plan/plan.js";
import { openFindings } from "../triage/ledger.js";
import { agentBadge } from "../util/agent-ui.js";
import { canAsk } from "../util/ask.js";
import { blue, bold, dim, green, log, red, yellow } from "../util/log.js";
import { gateDependencies } from "./deps.js";
import { init } from "./init.js";
import { runScan } from "./scan.js";
import { secureFolder } from "./secure-folder.js";

export interface SecureOptions {
  backend?: BackendName;
  verify?: boolean;
  outdated?: boolean;
  /** Verify findings at or above this severity (default medium). */
  minSeverity?: Severity;
  interview?: boolean;
  json?: boolean;
  /** Carry out the plan on one branch (see autopilot.ts). */
  apply?: boolean;
  /** Continue the last --apply run that stopped early. */
  resume?: boolean;
  /** Carry out this saved plan instead of checking again. */
  plan?: string;
  /** With apply: check again even when a recent plan could be used. */
  fresh?: boolean;
  /** In a folder of repositories: only these. */
  repo?: string[];
  /** Accept the settings in each repository's committed config (--trust-repo-config). */
  trustAll?: boolean;
  /** Called with the plan once it is known. */
  onPlan?: (p: Plan) => void;
  /** Carry out the plan with this id and no other, without asking: somebody has seen and approved it. */
  approve?: string;
  yes?: boolean;
  budget?: number;
  maxMinutes?: number;
  pr?: boolean;
  only?: Array<"now" | "next" | "later">;
}

const PLAN_KEY = "secure.plan";
const PLAN_MAX_AGE_H = 24;

/** The JSON next to a plan's Markdown; throws unless levi wrote exactly this plan here, on this machine. */
export function readPlan(root: string, file: string): Plan {
  const json = file.replace(/\.md$/, ".json");
  if (!existsSync(json)) throw new Error(`no plan at ${json}`);
  let plan: Plan;
  try {
    plan = JSON.parse(readFileSync(json, "utf8")) as Plan;
  } catch {
    throw new Error(`${json} is not a plan`);
  }
  // reports/ can be committed, and a plan carries gate verdicts: one written by someone else could wave a package through.
  if (!isTrusted(root, PLAN_KEY, plan))
    throw new Error(`${path.basename(json)} was changed, or not written by this version of levi on this machine, so it is not carried out; run \`levi secure\` for a new plan`);
  return plan;
}

/** The newest plan if it fits: written by levi here, for this commit, recent. `used`: already carried out. */
export function newestPlan(root: string, state: ProjectState, head: string | undefined): { plan: Plan; file: string; hours: number; used: boolean } | null {
  const files = [state.reportsDir, state.p("private", "plans")]
    .flatMap((d) =>
      existsSync(d)
        ? readdirSync(d)
            .filter((f) => /^plan-.*\.json$/.test(f))
            .map((f) => path.join(d, f))
        : [],
    )
    .sort((a, b) => path.basename(b).localeCompare(path.basename(a)));
  const file = files[0];
  if (!file || !head) return null;
  try {
    const plan = readPlan(root, file);
    const hours = (Date.now() - Date.parse(plan.createdAt)) / 3_600_000;
    return plan.commit === head && hours >= 0 && hours < PLAN_MAX_AGE_H ? { plan, file, hours, used: planWasRun(state, file) } : null;
  } catch {
    return null;
  }
}

/** The newest plan, if --apply can use it. */
function reusablePlan(root: string, state: ProjectState, head: string | undefined) {
  const p = newestPlan(root, state, head);
  return p && !p.used ? p : null;
}

/** An approval is for one plan. Any other plan, or none, stops here: nobody has agreed to it. */
function assertApproved(plan: Plan | undefined, id: string | undefined): void {
  if (id === undefined) return;
  if (!plan) throw new Error("there is no plan to approve: it was carried out, is older than a day, or was made for another commit. `levi next` says what to do");
  if (planId(plan) !== id) throw new Error("this is not the plan that was approved. Look at the current one (`levi next --show`) and approve it again");
}

/** Why --apply cannot work here, before any time or money is spent on checks. */
function assertCanApply(head: string | undefined): void {
  if (!head) throw new Error("--apply works on a branch: it needs a git repository with at least one commit");
}

/** Apply, or when nothing in the plan is levi's to do, say what is left for a person. */
async function carryOut(root: string, plan: Plan, file: string, o: Parameters<typeof applyPlan>[3]): Promise<number> {
  const items = actionableItems(plan, o.priorities);
  if (items.length === 0 || items.some((i) => hasWork(i, plan))) return applyPlan(root, plan, file, o);
  log.warn("nothing in this plan can be done by levi; by hand:");
  for (const i of items) {
    log.info(`${bold(i.id)} ${i.title}`);
    for (const s of i.manualSteps) log.info(`  - ${s}`);
  }
  return 0;
}

/**
 * One command for the whole check: (init) → scan + agent verification →
 * dependency gate (dry run) → CI/CD → earlier reports → a remediation plan
 * written by the plan agent, for the user to review. Changes no code.
 */
export async function secure(root: string, opts: SecureOptions): Promise<number> {
  if (opts.approve !== undefined) {
    if (opts.fresh) throw new Error("--approve is for a plan that is there; --fresh makes a new one");
    // A repository's config can ask for pull requests: pushing was not part of what was approved.
    opts = { ...opts, apply: true, yes: true, pr: opts.pr ?? false, budget: opts.budget ?? 5, maxMinutes: opts.maxMinutes ?? 60 };
  }
  const head = await headCommit(root);
  const repos = head ? [] : nestedRepos(root);
  if (repos.length && opts.approve !== undefined) throw new Error("--approve is for one repository: run it inside that one");
  if (repos.length) return secureFolder(root, repos, opts, secure);
  if (opts.repo?.length) throw new Error("--repo is for a folder that holds repositories");

  const state = new ProjectState(root);
  const t0 = Date.now();
  const applyOpts = { backend: opts.backend, yes: opts.yes, budget: opts.budget, maxMinutes: opts.maxMinutes, pr: opts.pr, priorities: opts.only };

  if (opts.resume) {
    const run = state.exists() ? resumableRun(state) : null;
    if (!run) throw new Error("no stopped `levi secure --apply` run to resume");
    const plan = readPlan(root, run.planFile);
    assertApproved(plan, opts.approve);
    return applyPlan(root, plan, run.planFile, applyOpts, run);
  }

  if (opts.plan && !opts.apply) throw new Error("--plan goes with --apply");
  if (opts.apply) {
    assertCanApply(head);
    if (opts.plan) {
      const file = path.resolve(opts.plan).replace(/\.md$/, ".json");
      const plan = readPlan(root, file);
      assertApproved(plan, opts.approve);
      if (plan.commit !== head) log.warn(`the plan was made at commit ${plan.commit ?? "?"}, HEAD is now ${head}: some items may not fit any more`);
      opts.onPlan?.(plan);
      printPlan(plan);
      return carryOut(root, plan, file, applyOpts);
    }
    // Other checks were asked for than the saved plan may have had.
    const otherChecks = opts.approve === undefined && (opts.outdated || opts.verify === false || (opts.minSeverity && opts.minSeverity !== "medium"));
    const last = !opts.fresh && !otherChecks && state.exists() ? reusablePlan(root, state, head) : null;
    assertApproved(last?.plan, opts.approve);
    if (last) {
      log.ok(`using ${path.basename(last.file, ".json")}, made ${last.hours < 1 ? `${Math.round(last.hours * 60)} min` : `${Math.round(last.hours)} h`} ago at this commit (\`--fresh\` checks again)`);
      opts.onPlan?.(last.plan);
      printPlan(last.plan);
      return carryOut(root, last.plan, last.file, applyOpts);
    }
  }

  // 1. Project profile and threat model
  if (!state.exists()) {
    log.info(bold("\n━━ 1/5 project profile and threat model (first run)\n"));
    await init(root, { backend: opts.backend, agent: true, interview: opts.interview !== false });
  } else {
    log.info(bold("\n━━ 1/5 project profile") + dim(" — using .levi/ (run `levi init` to update it)"));
  }
  const cfg = state.config();

  // 2. Scanners + verification
  log.info(bold("\n━━ 2/5 scanners and verification\n"));
  const scanned = await runScan(root, { verify: opts.verify, backend: opts.backend, minSeverity: opts.minSeverity ?? "medium" });

  // 3. Dependencies (gate only)
  log.info(bold("\n━━ 3/5 dependency updates through the supply-chain gate (nothing applied)\n"));
  let depResult: Awaited<ReturnType<typeof gateDependencies>> = { decisions: [], manual: [], agent: null };
  try {
    depResult = await gateDependencies(root, { outdated: opts.outdated, backend: opts.backend });
  } catch (e) {
    log.warn(`dependency gate failed: ${(e as Error).message}`);
  }

  // 4. CI/CD and earlier reports
  log.info(bold("\n━━ 4/5 CI/CD and earlier security reports\n"));
  const ci = analyzeCi(root);
  log.ok(ci.providers.length ? `CI/CD: ${ci.providers.join(", ")}${ci.gaps.length ? ` · no ${ci.gaps.join(", ")} checks` : " · all check types covered"}` : "CI/CD: no pipelines found");
  for (const a of ci.advice) log.info(`  ${a.topic} (not something levi does): ${a.text}`);
  const prior = state.priorReports().reports;
  const priorOpen = prior.reduce((n, r) => n + r.findings.filter((f) => f.status !== "fixed" && f.status !== "accepted").length, 0);
  log.ok(prior.length ? `earlier reports: ${prior.length}, ${priorOpen} findings not marked fixed` : "earlier reports: none recorded (add them, or other documents, with `levi context add`)");

  // 5. Plan
  log.info(bold("\n━━ 5/5 remediation plan\n"));
  const ledger = state.ledger();
  const input: PlanInput = {
    project: state.project(),
    threatModel: state.threatModel(),
    findings: openFindings(ledger),
    deps: depResult.decisions,
    removals: depResult.manual,
    ci,
    priorReports: prior,
    scan: { ran: scanned.ran, skipped: scanned.skipped },
  };
  const ctx = buildContext(input, ledger.findings.filter((f) => f.status === "false_positive").length);
  const allFps = ledger.findings.map((f) => f.fingerprint);

  let plan: Plan;
  if (ctx.refs.length === 0) {
    plan = finalizePlan({ summary: "No open findings, dependency actions, CI/CD gaps or open earlier-report findings.", items: [], notInPlan: [], openQuestions: [] }, ctx, {
      backend: "none",
      project: input.project.name,
      allFingerprints: allFps,
    });
  } else {
    const backend = await backendFor("plan", cfg, { override: opts.backend });
    log.step(`plan agent (${agentBadge(backend.name)}) is grouping ${ctx.refs.length} results by root cause and risk`);
    let last = "";
    let agentPlan: AgentPlan | null = null;
    for (let attempt = 0; attempt < 2 && !agentPlan; attempt++) {
      const { text } = await backend.run({
        role: "plan",
        system: planSystem(BASE),
        prompt:
          planPrompt(input, ctx, threatContext(input.threatModel, input.project, input.priorReports)) +
          (attempt ? `\n\nYour previous answer was not valid: ${last}\nReturn the corrected JSON object only.` : ""),
        ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
        stateRoot: root,
        label: `remediation plan (${ctx.refs.length} refs)${attempt ? " retry" : ""}`,
      });
      try {
        const parsed = AgentPlan.safeParse(extractJson(text));
        if (parsed.success) agentPlan = parsed.data;
        else
          last = parsed.error.issues
            .slice(0, 8)
            .map((i) => `${i.path.join(".")}: ${i.message}`)
            .join("; ");
      } catch (e) {
        last = (e as Error).message;
      }
    }
    if (!agentPlan) {
      log.warn(`the plan agent's answer did not validate (${last}); listing the results without its grouping`);
      agentPlan = { summary: "", items: [], notInPlan: [], openQuestions: [] };
    }
    plan = finalizePlan(agentPlan, ctx, { backend: backend.name, project: input.project.name, allFingerprints: allFps });
  }

  plan.commit = head;

  // Shared reports can be committed; a plan built on private earlier-report findings stays in private/.
  const usesPrivate = state.shared && cfg.reports.store === "local" && (ctx.refs.some((r) => r.kind === "prior") || prior.some((r) => r.facts.length));
  const dir = usesPrivate ? state.p("private", "plans") : state.reportsDir;
  if (usesPrivate) state.ensurePrivate();
  mkdirSync(dir, { recursive: true });
  const stamp = runStamp();
  const mdPath = path.join(dir, `plan-${stamp}.md`);
  writeFileSync(mdPath, renderPlan(plan));
  const jsonPath = path.join(dir, `plan-${stamp}.json`);
  writeFileSync(jsonPath, `${JSON.stringify(plan, null, 2)}\n`);

  trustValue(root, PLAN_KEY, plan);
  opts.onPlan?.(plan);

  if (opts.json) console.log(JSON.stringify(plan, null, 2));
  printPlan(plan);
  log.info(`\n${bold("Review the plan:")} ${path.relative(process.cwd(), mdPath) || mdPath}${usesPrivate ? dim("  (in .levi/private/: it uses earlier-report findings you keep out of git)") : ""}`);
  if (opts.apply) return carryOut(root, plan, jsonPath, applyOpts);
  log.info(
    dim(
      `Nothing was changed. ${((Date.now() - t0) / 1000).toFixed(0)}s. ${head ? (!canAsk() ? "`levi next` shows the plan and gives the command that carries it out once the user has agreed." : "Run `levi secure --apply` to carry out this plan on a branch, without checking again.") : "`levi secure --apply` needs a git repository; run levi inside one to have it make the changes."}`,
    ),
  );
  return 0;
}

const PRIO = { now: red("NOW  "), next: yellow("NEXT "), later: blue("LATER") } as const;

function printPlan(p: Plan): void {
  if (p.summary) log.info(`\n${p.summary}`);
  if (p.items.length === 0) {
    log.ok("nothing to fix");
    return;
  }
  log.info("");
  for (const it of p.items) {
    const auto = it.commands.length ? green(`→ ${it.commands.join("  &&  ")}`) : dim("by hand");
    log.info(`${PRIO[it.priority]} ${bold(it.id)} ${it.title} ${dim(`[${it.kind} · ${it.severity} · ${it.effort} · ${it.refs.length} ref${it.refs.length === 1 ? "" : "s"}]`)}`);
    log.info(`      ${auto}`);
  }
  const sev = (s: Severity) => p.items.filter((i) => severityRank(i.severity) >= severityRank(s)).length;
  log.info(
    dim(
      `\n${p.items.length} items: ${p.items.filter((i) => i.priority === "now").length} now, ${sev("high")} high or critical, ${p.items.filter((i) => i.commands.length).length} with a levi command`,
    ),
  );
}
