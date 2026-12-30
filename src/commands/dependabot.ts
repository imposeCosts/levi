import os from "node:os";
import path from "node:path";
import { candidates } from "../agents/router.js";
import { sandboxUnavailable } from "../agents/sandbox.js";
import { type BackendName, type Severity, SEVERITY_ORDER, severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { ensureTrust, trustValue } from "../config/user.js";
import { type RepoWork, readOrg, readRepo, sortAlerts } from "../deps/dependabot.js";
import { fixRepo, type Item, type RepoResult, type Target } from "../deps/fleet.js";
import { detectStack } from "../detect/stack.js";
import { cloneTestCommand } from "../fix/run-tests.js";
import { fetchBranch, fleetHome, freshClone, git, hardenGit, ownRepoOnly } from "../git/clones.js";
import { openDraftPr } from "../git/pull-request.js";
import { runStamp } from "../git/worktree.js";
import { agentTarget } from "../util/agent-ui.js";
import { runUsage } from "../util/events.js";
import { which } from "../util/exec.js";
import { bold, dim, green, log, red, withPrefix, yellow } from "../util/log.js";
import { limitWork, mapLimit } from "../util/pool.js";
import { budgetStop } from "./autopilot.js";
import { canAsk } from "../util/ask.js";

/**
 * `levi dependabot`: what Dependabot reports, for one repository or a whole organisation. It shows
 * the open work, asks everything it has to ask, lets several agents work at the same time, and asks
 * once more before anything is pushed. It never merges, closes or comments on Dependabot's own pull
 * requests and never dismisses an alert.
 */
export interface DependabotOptions {
  repo?: string[];
  org?: string;
  dryRun?: boolean;
  agents?: number;
  minSeverity?: Severity;
  budget?: number;
  maxMinutes?: number;
  backend?: BackendName;
  agent?: boolean;
  pr?: boolean;
  yes?: boolean;
  json?: boolean;
  trustAll?: boolean;
}

export const MAX_AGENTS = 8;
const DEFAULT_AGENTS = 3;

/** owner/name of the "origin" remote, when that is on github.com. */
export async function originRepo(root: string): Promise<string | null> {
  const url = await git(root, ["remote", "get-url", "origin"]).catch(() => "");
  return /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|(?:ssh:\/\/)?git@github\.com[:/])([^/]+\/[^/]+?)(?:\.git)?\/?$/.exec(url)?.[1] ?? null;
}

const severities = (w: RepoWork) => SEVERITY_ORDER.map((s) => [s, w.alerts.filter((a) => a.severity === s).length] as const).filter(([, n]) => n);
const summary = (w: RepoWork) => {
  const alerts = severities(w)
    .map(([s, n]) => `${n} ${s}`)
    .join(", ");
  const failing = w.prs.filter((p) => p.checks === "fail").length;
  return `${alerts ? `alerts: ${alerts}` : w.unread.some((u) => u.startsWith("alerts:")) ? "alerts not read" : w.skip && !w.branch ? "not read" : "no alerts"} · ${w.prs.length} Dependabot PR(s)${failing ? `, checks fail on ${failing}` : ""}`;
};
const packagesOf = (w: RepoWork) => new Set(sortAlerts(w.alerts).usable.map((a) => `${a.ecosystem}:${a.name}:${path.posix.dirname(a.manifest)}`)).size;
const hasWork = (w: RepoWork) => !w.skip && (packagesOf(w) > 0 || w.prs.length > 0);
const urgent = (w: RepoWork) => sortAlerts(w.alerts).usable.some((a) => severityRank(a.severity) >= severityRank("high"));

function overview(repos: RepoWork[]): void {
  for (const w of repos) {
    log.info(`${bold(w.repo)}  ${summary(w)}`);
    if (w.skip) log.info(dim(`    skipped: ${w.skip}`));
    else if (packagesOf(w)) log.info(dim(`    ${packagesOf(w)} package(s) with a fixed version`));
    if (!w.skip && w.prs.length) log.info(dim(`    ${w.prs.map((p) => `#${p.number}`).join(", ")}: what they update is read once the work starts`));
    for (const m of sortAlerts(w.alerts).manual) log.info(`    ${yellow("for you:")} ${m}`);
    for (const u of w.unread) log.warn(`${w.repo}: not read: ${u}`);
  }
}

async function collect(root: string, o: DependabotOptions, prefix: string): Promise<{ repos: RepoWork[]; unread: string[]; off?: string[]; own: string | null }> {
  const own = await originRepo(root);
  let read: { repos: RepoWork[]; unread: string[]; off?: string[] };
  if (o.org) read = await readOrg(root, o.org, prefix);
  else {
    // GitHub ignores case in names. Twice the same one would be two runs in the same clone.
    const names = o.repo?.length ? o.repo.filter((r, i, all) => all.findIndex((x) => x.toLowerCase() === r.toLowerCase()) === i) : own ? [own] : [];
    if (!names.length) throw new Error("this directory has no origin on github.com: name repositories (--repo owner/name) or an organisation (--org name)");
    read = { repos: await mapLimit(names, 6, (r) => readRepo(root, r, prefix)), unread: [] };
  }
  if (o.minSeverity) {
    const min = severityRank(o.minSeverity);
    for (const w of read.repos) {
      w.alerts = w.alerts.filter((a) => severityRank(a.severity) >= min);
      // A pull request says nothing about severity; its versions still count when an alert asks for the package.
      if (!w.alerts.length) w.prs = [];
    }
  }
  read.repos.sort((a, b) => Math.max(0, ...b.alerts.map((x) => severityRank(x.severity))) - Math.max(0, ...a.alerts.map((x) => severityRank(x.severity))) || a.repo.localeCompare(b.repo));
  return { ...read, own };
}

/** The code of one repository, ready to work on: your own checkout when it is set up for levi, otherwise a clone. */
async function prepare(root: string, w: RepoWork, own: string | null): Promise<Target> {
  const mine = own?.toLowerCase() === w.repo.toLowerCase() && new ProjectState(root).exists();
  const at = mine ? { root, base: await fetchBranch(root, w.branch) } : await freshClone(w.repo, w.branch);
  const state = new ProjectState(at.root);
  return { work: w, state, base: at.base, cloned: !mine, cfg: state.config() };
}

const esc = (s: string) =>
  s
    .replace(/\|/g, "\\|")
    .replace(/\s*\n\s*/g, " ")
    .replace(/[<>]/g, (c) => (c === "<" ? "&lt;" : "&gt;"));
const WORD: Record<Item["outcome"], string> = { done: "updated", adapted: "updated, code adapted by an agent", held: "held by the gate", blocked: "blocked by the gate", "left-out": "left out" };
const onBranch = (i: Item) => i.outcome === "done" || i.outcome === "adapted";
const testLine = (r: RepoResult) => `${r.tests === "pass" ? "pass" : r.tests === "fail" ? "**fail**" : "**not run**"}${r.testNote ? ` (${esc(r.testNote)})` : ""}`;

/** About one repository only: this is also the text of its pull request. */
export function repoReport(r: RepoResult): string {
  const out: string[] = [];
  if (r.error) out.push(`- Stopped: ${esc(r.error)}`);
  if (r.branch) out.push(`- Branch \`${r.branch}\`: ${r.commits} commit(s). Tests: ${testLine(r)}`);
  const prs = [...new Set(r.items.filter(onBranch).flatMap((i) => i.update.prs))].sort((a, b) => a - b);
  if (prs.length) out.push(`- Covers what these Dependabot pull requests ask for: ${prs.map((n) => `#${n}`).join(", ")}. Dependabot normally closes them once this is merged.`);
  if (r.items.length) {
    out.push("", "| package | from → to | severity | result | why |", "|---|---|---|---|---|");
    for (const i of r.items) {
      const c = (i.decision ?? i.update).candidate;
      out.push(
        `| \`${c.ecosystem}:${c.name}\`${c.dir && c.dir !== "." ? ` in \`${esc(c.dir)}\`` : ""} | ${c.from ?? "?"} → ${c.version} | ${i.update.severity ?? "—"} | ${WORD[i.outcome]} | ${esc(i.detail).slice(0, 400) || i.update.alerts.map((a) => a.id).join(", ") || "—"} |`,
      );
    }
  }
  if (r.manual.length) out.push("", "For you to do:", "", ...r.manual.map((m) => `- ${esc(m)}`));
  if (!out.length) out.push("- Nothing left to update: the code is ahead of the alerts and pull requests.");
  // Messages of tools name paths on this computer; this text may become public.
  return out
    .join("\n")
    .replaceAll(r.root || "\0", ".")
    .replaceAll(os.homedir(), "~");
}

function printResult(r: RepoResult): void {
  const mark = r.error ? red("✗") : r.branch && r.tests === "pass" ? green("✓") : yellow("!");
  log.info(`${mark} ${bold(r.repo)}  ${r.branch ? `${r.branch} · tests ${r.tests}${r.testNote ? ` (${r.testNote})` : ""}` : (r.error ?? "no branch")}`);
  for (const i of r.items)
    log.info(
      `    ${(onBranch(i) ? green : yellow)(WORD[i.outcome])}: ${i.update.candidate.name} ${i.update.candidate.from ?? "?"} → ${(i.decision ?? i.update).candidate.version}${i.detail ? dim(`  ${i.detail.slice(0, 200)}`) : ""}`,
    );
  for (const m of r.manual) log.info(`    ${yellow("for you:")} ${m}`);
}

export async function dependabot(root: string, o: DependabotOptions): Promise<number> {
  if (o.agents !== undefined && !(Number.isInteger(o.agents) && o.agents >= 1 && o.agents <= MAX_AGENTS)) throw new Error(`--agents must be a number from 1 to ${MAX_AGENTS}`);
  for (const [name, v] of [
    ["--budget", o.budget],
    ["--max-minutes", o.maxMinutes],
  ] as const)
    if (v !== undefined && !(v > 0)) throw new Error(`${name} must be a number above 0`);
  if (!(await which("gh"))) throw new Error("gh is not installed: levi reads alerts and pull requests with your gh login (https://cli.github.com)");
  hardenGit();

  // 1. What is open. Read only.
  log.step(`reading Dependabot alerts and pull requests${o.org ? ` of ${o.org}` : ""}`);
  const { repos, unread, off = [], own } = await collect(root, o, new ProjectState(root).config().output.branchPrefix);
  overview(repos);
  for (const u of unread) log.warn(`not read: ${u}`);
  if (off.length) log.warn(`Dependabot alerts are switched off, so nothing is known about: ${off.join(", ")}`);
  const incomplete = unread.length > 0 || repos.some((w) => w.unread.length);
  let chosen = repos.filter(hasWork);
  const tty = canAsk() && !o.yes;
  const end = (message: string) => {
    log.info(message);
    if (o.json) console.log(JSON.stringify({ repos, alertsOff: off, results: [] }, null, 2));
    return incomplete ? 2 : 0;
  };
  if (!chosen.length) return end(incomplete ? "Nothing levi can work on in what could be read." : "Nothing for levi to do.");
  if (o.dryRun) return end("Dry run: nothing was cloned or changed.");
  if (!tty && !o.yes) return end("No terminal to ask questions at: nothing was changed. Use --yes to start without questions.");

  // 2. Every question, before any work.
  const { checkbox, confirm, select } = await import("@inquirer/prompts");
  if (tty && chosen.length > 1) {
    const picked = await checkbox({ message: "Which repositories?", pageSize: 20, choices: chosen.map((w) => ({ name: `${w.repo}  ${summary(w)}`, value: w.repo, checked: urgent(w) })) });
    chosen = chosen.filter((w) => picked.includes(w.repo));
    if (!chosen.length) return end("No repository chosen: nothing was changed.");
  }
  log.step(`getting the code of ${chosen.length} repositor${chosen.length === 1 ? "y" : "ies"}`);
  const failed: RepoResult[] = [];
  const targets = (
    await mapLimit(chosen, 4, async (w) => {
      try {
        return await prepare(root, w, own);
      } catch (e) {
        failed.push({ repo: w.repo, root: "", base: "", commits: 0, tests: "not run", testNote: "", items: [], manual: [], error: (e as Error).message });
        return null;
      }
    })
  ).filter((t): t is Target => !!t);

  const noBox = await sandboxUnavailable();
  const ask: Array<{ t: Target; cmd: string[] }> = [];
  for (const t of targets.filter((x) => x.cloned)) {
    // The clone's configuration was written by whoever can push there.
    await withPrefix(t.work.repo, () => ensureTrust(t.state.root, t.state.repoConfigRaw(), { trustAll: o.trustAll, tty }));
    t.cfg = t.state.config();
    if (noBox) {
      t.untested = `code of a cloned repository only runs in a sandbox (${noBox})`;
      continue;
    }
    if (cloneTestCommand(t.state.root, t.cfg)) continue;
    const cmd = t.cfg.fix.testCommand ?? detectStack(t.state.root).testCommand;
    if (!cmd?.length) t.untested = "levi found no test command";
    else if (o.trustAll) trustValue(t.state.root, "fix.testCommand", cmd);
    else ask.push({ t, cmd });
  }
  if (ask.length && tty) {
    const ok = await checkbox({
      message: "Run these test commands? They run code of that repository, in a sandbox without your home directory but with network. Without tests no agent changes code there.",
      pageSize: 20,
      choices: ask.map((a) => ({ name: `${a.t.work.repo}: ${a.cmd.join(" ")}`, value: a.t.work.repo })),
    });
    for (const a of ask) if (ok.includes(a.t.work.repo)) trustValue(a.t.state.root, "fix.testCommand", a.cmd);
  }
  for (const t of targets) {
    t.cfg = { ...t.cfg, fix: { ...t.cfg.fix, testCommand: cloneTestCommand(t.state.root, t.cfg) } };
    if (!t.cfg.fix.testCommand?.length) t.untested ??= t.cloned ? "you have not approved its test command" : "no test command (fix.testCommand)";
  }

  let agents = o.agents ?? DEFAULT_AGENTS;
  if (targets.length && tty) {
    if (o.agent !== false) {
      const names = o.backend
        ? [o.backend]
        : [...new Set((await Promise.all((["upgrade", "review", "deps"] as const).map((r) => candidates(r, targets[0]!.cfg)))).map((l) => l[0]).filter((n) => !!n))];
      if (names.length)
        log.info(
          `Agents judge unclear updates and repair code that an update breaks. They cost money or use up your plan. Code goes to: ${[...new Set(names.map((n) => agentTarget(n!, targets[0]!.cfg).where))].join(", ")}.`,
        );
      else log.warn("no agent is available: unclear updates are held, and updates that break the tests are left out (see `levi doctor`)");
      if (o.agents === undefined && names.length)
        agents = await select({
          message: "How many agents may work at the same time?",
          default: DEFAULT_AGENTS,
          choices: Array.from({ length: MAX_AGENTS }, (_, i) => ({ name: String(i + 1), value: i + 1 })),
        });
    }
    const go = await confirm({
      message: `Start on ${targets.length === 1 ? targets[0]!.work.repo : `${targets.length} repositories`}? levi works on new branches and pushes nothing without asking.`,
      default: true,
    });
    if (!go) return end("Nothing was changed.");
  }

  // 3. Work: repositories side by side, and one limit for all agents and all test runs together.
  const started = Date.now();
  const stop = () => budgetStop(o, started, runUsage().cost_usd);
  const stamp = runStamp();
  let results: RepoResult[];
  limitWork({ agents, tests: Math.max(1, Math.min(agents, Math.floor(os.cpus().length / 4))), stop });
  try {
    results = await mapLimit(targets, agents, (t) =>
      withPrefix(t.work.repo, async () => {
        try {
          return await fixRepo(t, { backend: o.backend, agent: o.agent !== false, stamp, stop });
        } catch (e) {
          return { repo: t.work.repo, root: t.state.root, base: t.base, commits: 0, tests: "not run" as const, testNote: "", items: [], manual: [...t.work.manual], error: (e as Error).message };
        }
      }),
    );
  } finally {
    limitWork(null);
  }
  results.push(...failed);

  // 4. What came of it. A run over other repositories is reported outside the current project.
  const home = ownRepoOnly(o, root) ? new ProjectState(root) : new ProjectState(fleetHome());
  const report = () =>
    home.writeReport(
      `dependabot-${stamp}.md`,
      [
        `# levi dependabot`,
        "",
        `_Generated ${new Date().toISOString()}_`,
        "",
        ...results.flatMap((r) => [`## ${r.repo}`, "", repoReport(r), ...(links.get(r.repo) ? [`- Draft PR: ${links.get(r.repo)}`] : []), ""]),
      ].join("\n"),
    );
  const links = new Map<string, string>();
  const file = report(); // before the question, so that Ctrl-C does not lose it
  log.info("");
  results.forEach(printResult);
  log.ok(`report: ${file}`);
  for (const r of results) if (r.branch) log.info(dim(`look at ${r.repo}: git -C ${r.root} log -p ${r.base.slice(0, 10)}..${r.branch}`));

  // 5. Publish what you choose.
  const ready = results.filter((r) => r.branch);
  let push = o.pr ? ready.filter((r) => r.tests === "pass") : [];
  if (o.pr === undefined && tty && ready.length) {
    const picked = await checkbox({
      message: "Push which branches and open draft pull requests?",
      choices: ready.map((r) => ({ name: `${r.repo}  ${r.commits} commit(s), tests ${r.tests}`, value: r.repo, checked: false })),
    });
    push = ready.filter((r) => picked.includes(r.repo));
  }
  let unpushed = 0;
  for (const r of push) {
    const n = r.items.filter(onBranch).length;
    try {
      const url = await openDraftPr(r.root, { branch: r.branch!, title: `levi: ${n} dependency update(s) from Dependabot`, body: repoReport(r), since: r.base });
      links.set(r.repo, url);
      log.ok(`${r.repo}: draft PR ${url}`);
    } catch (e) {
      unpushed++;
      log.warn(`${r.repo}: draft PR not opened: ${(e as Error).message}`);
    }
  }
  if (links.size) report();
  if (o.pr && ready.length > push.length) log.warn(`${ready.length - push.length} branch(es) not pushed, because their tests did not pass`);
  if (o.json) console.log(JSON.stringify({ repos, alertsOff: off, results: results.map((r) => ({ ...r, pr: links.get(r.repo) })) }, null, 2));
  if (unpushed || results.some((r) => r.error)) return 1;
  return incomplete || results.some((r) => r.manual.length || r.tests !== "pass" || r.items.some((i) => !onBranch(i))) ? 2 : 0;
}
