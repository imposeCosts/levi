#!/usr/bin/env node
import path from "node:path";
import { Argument, Command, InvalidArgumentError, Option } from "commander";
import { BackendName, Severity } from "./config/schema.js";
import { ProjectState } from "./config/state.js";
import { ensureTrust } from "./config/user.js";
import { fleetHome, ownRepoOnly } from "./git/clones.js";
import { startTariffCheck } from "./knowledge/telemetry.js";
import { Role } from "./tools/registry.js";
import { canAsk, setAuto } from "./util/ask.js";
import { configureAgentUi, onAgentActivity, onAgentDone } from "./util/agent-ui.js";
import { formatEvent, formatUsage } from "./util/event-print.js";
import { emit, initEvents, joinEvents, runUsage, tailEvents } from "./util/events.js";
import { dim, log, printLine, setLogSink, setVerbose } from "./util/log.js";
import { markRunning } from "./util/running.js";
import { VERSION } from "./util/version.js";

const program = new Command();

program
  .name("levi")
  .description("Local security agent: threat model, scan, triage, patch, and gate dependency updates against supply-chain compromise.")
  .version(VERSION)
  .option("-C, --cwd <dir>", "project directory", process.cwd())
  .option("-v, --verbose", "debug output")
  .option("--debug", "show live what levi does and every exchange with the agent (also: LEVI_DEBUG=1)")
  .option("--debug-full", "like --debug, with prompts, replies and tool results in full (also: LEVI_DEBUG=full)")
  .option("--trust-repo-config", "accept commands, hosts and paths set in this repo's .levi/config.yaml without asking")
  .option(
    "--auto",
    "never ask: carry on with the default answers; `secure` also carries out its plan, on its own branch. Pushes levi's branch and opens a draft PR (not with --no-pr); never merges. Does not skip the supply-chain gate or the sandbox, or approve this repo's commands",
  )
  .option("--no-event-log", "do not write the run's event log to .levi/.work/logs/")
  .hook("preAction", async (_cmd, action) => {
    const o = program.opts();
    setAuto(!!o.auto);
    const env = process.env.LEVI_DEBUG;
    const debug = o.debugFull || env === "full" ? "full" : o.debug || (env && env !== "0") ? "on" : false;
    setVerbose(!!o.verbose || debug !== false);
    const name = action.name();
    if (name === "mcp" || name === "logs" || name === "next") return; // mcp joins its parent's run; the others only read
    if (LONG.has(name) && action.parent === program) endRun = markRunning(root(), name);
    const full = debug === "full";
    const { file } = initEvents({
      command: name,
      // The log of a run over other repositories names them: it does not go into this project.
      stateRoot: name === "dependabot" && !ownRepoOnly(action.opts(), root()) ? fleetHome() : root(),
      debug,
      eventLog: o.eventLog !== false,
      argv: process.argv.slice(2),
      printer: (e) => {
        const line = formatEvent(e, { full });
        if (line) printLine(line);
      },
      // "calling ✻ Claude Code …" before, a live status line during, and a result line with
      // token usage after every agent run. In --debug mode the event lines say the same.
      onActivity: onAgentActivity,
      onAgentEnd: onAgentDone,
    });
    configureAgentUi({ print: debug === false, live: debug === false });
    setLogSink((level, msg) => emit("log", { level, msg }));
    // Tool calls made inside `levi mcp` (Claude Code / Codex backends) land in the
    // same file from another process: follow it to show them live.
    if (debug !== false && file) {
      stopTail = tailEvents(
        file,
        (e) => {
          const line = formatEvent(e, { full });
          if (line) printLine(line);
        },
        { filter: (e) => e.src === "mcp" },
      );
    }
    // Commands, hosts and paths that only the repo's committed config sets need your OK first.
    if (TRUST_CHECKED.has(name)) {
      const st = new ProjectState(root());
      if (st.exists()) {
        try {
          await ensureTrust(st.root, st.repoConfigRaw(), { trustAll: !!o.trustRepoConfig, tty: canAsk() });
        } catch (e) {
          log.warn(`could not check repo config trust: ${(e as Error).message}`);
        }
        if (WRITES_FINDINGS.has(name) && action.parent === program) await (await import("./config/findings-store.js")).settleFindings(st, canAsk() && !action.opts().json);
      }
    }
    if (REMINDS.has(name) && action.parent === program && !action.opts().json && !action.opts().since) {
      try {
        await (await import("./setup/reminder.js")).remindToUpdate(async () => (await import("./commands/setup.js")).setup(root(), { update: true, yes: true }), { ask: !action.opts().yes });
      } catch (e) {
        // Ctrl-C at the question ends levi, as at every other question.
        if ((e as Error).name === "ExitPromptError") throw e;
        log.debug(`no reminder to update: ${(e as Error).message}`);
      }
    }
    finishTariffCheck = startTariffCheck(name, VERSION);
  });

/** What `levi next` waits for, and does not repeat by itself when it failed. */
const LONG = new Set(["init", "setup", "secure", "go", "scan", "fix", "deps", "upgrade", "pr"]);
let endRun: ((exit: number) => void) | null = null;

let finishTariffCheck: (() => Promise<void>) | null = null;

const TRUST_CHECKED = new Set([
  "triage",
  "init",
  "context",
  "upgrade",
  "secure",
  "scan",
  "fix",
  "deps",
  "check",
  "install",
  "go",
  "report",
  "doctor",
  "chat",
  "dependabot",
  "approve",
  "review",
  "watch",
  "incident",
  "add",
]);

/** Before these levi offers to update old scanners and rules. */
const REMINDS = new Set(["scan", "secure", "go", "deps"]);

const WRITES_FINDINGS = new Set(["init", "scan", "triage", "secure", "go", "fix", "deps", "upgrade"]);

let stopTail: (() => void) | null = null;
const runStarted = Date.now();

const root = () => path.resolve(program.opts().cwd as string);
/** What --auto answers for commands that ask before they start. */
const unasked = () => (program.opts().auto ? { yes: true } : {});
/** --auto also opens the draft PR, unless --no-pr. */
const autoPr = (o: { pr?: boolean }) => (program.opts().auto ? { pr: o.pr ?? true } : {});
const backendOpt = () => new Option("-b, --backend <name>", "use this agent backend for every role (default: levi picks per role; see `levi doctor`)").choices(BackendName.options);

async function main(fn: () => Promise<number | void>): Promise<void> {
  let error: string | undefined;
  try {
    process.exitCode = (await fn()) ?? 0;
  } catch (e) {
    error = (e as Error).message;
    log.error(error);
    if (program.opts().verbose || program.opts().debug || program.opts().debugFull) console.error(e);
    process.exitCode = 1;
  } finally {
    endRun?.(Number(process.exitCode ?? 0));
    await finishTariffCheck?.();
    await (await import("./knowledge/cve-mcp.js")).closeCveMcp();
    stopTail?.();
    const usage = runUsage();
    if (usage.agents) log.info(`${dim("Σ")} tokens: ${formatUsage(usage)}`);
    emit("run.end", { exitCode: process.exitCode, ms_total: Date.now() - runStarted, ...(usage.agents ? { usage } : {}), ...(error ? { error } : {}) });
  }
}

program
  .command("doctor")
  .description("check scanners, agent backends and API keys")
  .option("--json", "machine-readable output")
  .option("--routing", "instead, show which model solved how many fixes in this project, and what stopped it")
  .option("--package-settings", "instead, check npm, pnpm, yarn, bun, uv and pip settings in your home directory (printed, never stored)")
  .action((o) => main(async () => (await import("./commands/doctor.js")).doctor(root(), o)));

program
  .command("setup")
  .description(
    "install the scanners (opengrep, gitleaks, osv-scanner, trivy, zizmor, yara-x with its rules) and, on Linux, the code index (codegraph) from GitHub releases: cooldown-aged, checksum-verified",
  )
  .argument(
    "[tools...]",
    "only these tools or rule packs (opengrep-rules, semgrep-rules, trailofbits-rules) (default: at a terminal you tick them, else the usual ones); joern (1.8 GB, needs Java 21) and guarddog (120 MB, needs uv) are installed only when ticked or named",
  )
  .option("--dry-run", "show what would be installed")
  .option("-y, --yes", "install without asking")
  .option("--force", "reinstall tools that are already on PATH")
  .option("--min-age <days>", "release cooldown in days (default: dep-policy cooldownDays, else 7)", (v) => Number(v))
  .option("--require-signatures", "fail unless a cosign signature can be verified")
  .option("--trailofbits-skills", "instead of scanners, install Trail of Bits' security skills for levi's agents (optional)")
  .option("--semgrep-rules", "instead of scanners, download Semgrep's own rules, for your internal use only (optional)")
  .action((tools: string[], o) => main(async () => (await import("./commands/setup.js")).setup(root(), { ...o, ...unasked(), tools })));

program
  .command("update")
  .description("bring the scanners, malware rules and GuardDog that are installed up to date, with the same cooldown and checks as `levi setup`; levi offers this itself every 7 days")
  .option("--dry-run", "show what would be updated")
  .option("-y, --yes", "update without asking")
  .option("--min-age <days>", "release cooldown in days (default: dep-policy cooldownDays, else 7)", (v) => Number(v))
  .action((o) => main(async () => (await import("./commands/setup.js")).setup(root(), { ...o, ...unasked(), update: true })));

program
  .command("init")
  .description("detect the stack, draft a threat model from code, interview the owner, write .levi/")
  .addOption(backendOpt())
  .addOption(
    new Option("--mode <mode>", "auto: the agent sets it up, no questions; guided: agent draft, then interview; interview: questions only, no agent (default: ask at a terminal, else auto)").choices([
      "auto",
      "guided",
      "interview",
    ]),
  )
  .option("--no-agent", "same as --mode interview")
  .option("--no-interview", "same as --mode auto")
  .addOption(new Option("--exposure <who>", "who can reach the system, if you know: internal = company network or behind a VPN").choices(["internet", "internal", "local-cli", "library"]))
  .option("--render", "only re-render threat-model.md from threat-model.yaml")
  .option(
    "--report <[kind:]path-or-link...>",
    "earlier security reports and other documents to read in: pentest, bug-bounty, agentic (e.g. Artex), audit, doc or other; files or folders; PDF, Word (.docx), Markdown, text, HTML, SARIF or CSV",
  )
  .action((o) => main(async () => (await import("./commands/init.js")).init(root(), o)));

program
  .command("go")
  .description("the easy way: check this app, fix what levi can on a separate copy, and offer the fixes as a draft pull request; plain words, at most a few questions")
  .addOption(backendOpt())
  .option("--budget <usd>", "start no new fixes once the reported cost reaches this (default: 5)", (v) => Number(v))
  .option("--max-minutes <n>", "start no new fixes after this many minutes of fixing (default: 60)", (v) => Number(v))
  .option("--pr", "open the draft pull request without asking")
  .option("--no-pr", "do not offer a pull request")
  .option("-y, --yes", "start without asking")
  .action((o) => main(async () => (await import("./commands/go.js")).go(root(), { ...o, ...unasked(), ...autoPr(o) })));

program
  .command("secure")
  .description("run every check (scanners + agent verification, dependency gate, CI/CD, earlier reports) and have an agent write a fix plan for you to review; changes no code")
  .addOption(backendOpt())
  .option("--no-verify", "skip agent verification of findings")
  .option("--outdated", "also gate updates of outdated (not only vulnerable) dependencies")
  .addOption(new Option("--min-severity <level>", "verify findings at or above this").choices(Severity.options).default("medium"))
  .option("--no-interview", "on a first run, skip the init interview")
  .option("--json", "also print the plan as JSON")
  .option("--apply", "carry out the last plan if it is recent, else check first; on one branch: fixes, CI hardening, dependency updates, rescan, before/after report")
  .option("--approve <plan-id>", "carry out this plan and no other, without asking (the id is in `levi next`); pushes nothing unless --pr is given; default limits: $5 and 60 minutes")
  .option("-y, --yes", "with --apply: do not ask first; in a folder of repositories: take all of them")
  .option("--budget <usd>", "with --apply: stop starting new work once reported agent cost reaches this", (v) => Number(v))
  .option("--max-minutes <n>", "with --apply: stop starting new work after this many minutes", (v) => Number(v))
  .option("--only <priorities>", "with --apply: only these priorities, e.g. now or now,next", (v) => {
    const list = v.split(",").map((x) => x.trim());
    const bad = list.filter((x) => !["now", "next", "later"].includes(x));
    if (bad.length) throw new Error(`--only: unknown priority ${bad.join(", ")} (now, next, later)`);
    return list;
  })
  .option("--pr", "with --apply: push the branch and open a draft PR (gh)")
  .option("--no-pr", "push nothing, also with --auto or output.draftPr")
  .option("--plan <file>", "with --apply: carry out this plan (plan-*.md in the reports folder) without running the checks again")
  .addOption(new Option("--fresh", "with --apply: run all checks again even if there is a recent plan").conflicts(["plan", "resume"]))
  .option("--repo <dir...>", "in a folder that holds several repositories: only these (default: ask)")
  .option("--resume", "continue the last --apply run that stopped early")
  .action((o) =>
    main(async () =>
      (await import("./commands/secure.js")).secure(root(), { ...o, ...(program.opts().auto ? { apply: true, yes: true } : {}), ...autoPr(o), trustAll: !!program.opts().trustRepoConfig }),
    ),
  );

program
  .command("upgrade")
  .description("major-version upgrade of a runtime or package on its own branch: levi changes the version, the agent adapts the code until the tests pass, a second agent reviews")
  .argument("<target>", "nodejs@22, python@3.13, go@1.24, next@15.1.0, django, pkg:npm/express@5.1.0 (runtimes and known frameworks default to the newest supported line)")
  .addOption(backendOpt())
  .option("--no-agent", "only change the version and run the tests; no agent")
  .option("--pr", "push the branch and open a draft PR (gh)")
  .option("--no-pr", "push nothing, also with --auto or output.draftPr")
  .action((target: string, o) => main(async () => (await import("./commands/upgrade.js")).upgrade(root(), target, { ...o, ...autoPr(o) })));

program
  .command("dependabot")
  .description("fix Dependabot's alerts and pull requests, in this repository, several, or a whole organisation: shows what is open, asks, then runs several agents at once; one branch per repository")
  .addOption(new Option("--repo <owner/name...>", "these repositories on github.com (cloned into levi's cache)").conflicts("org"))
  .option("--org <name>", "every repository of this organisation (needs an owner or security manager)")
  .option("--dry-run", "only show what is open; clones and changes nothing")
  .option("--agents <n>", "how many agents may work at the same time, 1 to 8 (default: ask, or 3)", (v) => Number(v))
  .addOption(new Option("--min-severity <level>", "only alerts at or above this, and no pull requests without an alert").choices(Severity.options))
  .option("--budget <usd>", "start no more agents once reported agent cost reaches this", (v) => Number(v))
  .option("--max-minutes <n>", "start nothing new after this many minutes", (v) => Number(v))
  .addOption(backendOpt())
  .option("--no-agent", "no agents: unclear updates are held, and updates that break the tests are left out")
  .option("--pr", "push the branches whose tests pass and open draft PRs without asking")
  .option("--no-pr", "push nothing, also with --auto or output.draftPr")
  .option("-y, --yes", "do not ask; test commands of cloned repositories still need --trust-repo-config")
  .option("--json", "also print the result as JSON")
  .action((o) => main(async () => (await import("./commands/dependabot.js")).dependabot(root(), { ...o, ...unasked(), ...autoPr(o), trustAll: !!program.opts().trustRepoConfig })));

const contextCmd = program
  .command("context")
  .description("write the project's security context: .levi/SECURITY_CONTEXT.md, and with consent a security section in AGENTS.md / CLAUDE.md, a SECURITY.md draft and an SBOM")
  .option("--agents-md", "add or update the security section in AGENTS.md / CLAUDE.md without asking")
  .option("--no-agents-md", "do not touch AGENTS.md / CLAUDE.md")
  .option("--security-md", "write a SECURITY.md disclosure-policy draft if there is none")
  .option("--sbom", "write a CycloneDX SBOM to .levi/sbom.cdx.json (trivy)")
  .action((o) =>
    main(async () => {
      const { writeContextPack } = await import("./context/pack.js");
      const state = new ProjectState(root());
      if (!state.exists()) throw new Error("run `levi init` first");
      const files = await writeContextPack(root(), { agentsMd: o.agentsMd === undefined ? "ask" : o.agentsMd, securityMd: o.securityMd, sbom: o.sbom });
      for (const f of files) log.ok(`wrote ${path.relative(process.cwd(), f) || f}`);
    }),
  );

contextCmd
  .command("add")
  .description("read pentest and bug bounty reports, audits, design documents and other files into levi's picture of this project, and add what is new to the threat model")
  .argument(
    "<[kind:]path-or-link...>",
    "files, folders or links; kinds: pentest, bug-bounty, agentic, audit, doc (found out from the text when left out); PDF, Word (.docx), Markdown, text, HTML, SARIF or CSV",
  )
  .addOption(backendOpt())
  .option("--no-update", "do not add to the threat model")
  .action((files: string[], o) => main(async () => (await import("./commands/context-add.js")).contextAdd(root(), files, o)));
contextCmd
  .command("list")
  .description("what was added, and what levi took from it")
  .option("--json", "print it as JSON")
  .action((o) => main(async () => (await import("./commands/context-add.js")).contextList(root(), o)));
contextCmd
  .command("remove")
  .description("forget what was read from these sources")
  .argument("<ids...>", "ids from `levi context list`, such as R2")
  .action((ids: string[]) => main(async () => (await import("./commands/context-add.js")).contextRemove(root(), ids)));

program
  .command("scan")
  .description("run the scanners, have agents read your code for vulnerabilities with the scanners' findings as leads, then have agents verify what is new")
  .option("--no-verify", "scanners and ledger only: no agent reads the code or verifies findings (no LLM calls)")
  .option("--no-hunt", "agents verify what the scanners report, but do not read the code for more")
  .addOption(new Option("--read-all", "agents read all of your code again, not only new and changed files, without the limit of triage.hunt.maxBatches").conflicts(["since"]))
  .addOption(
    new Option("--passes <n>", "how often agents read each file, 1 to 3: a later pass looks for what the earlier ones missed, and costs as much again (default: triage.hunt.passes, which is 2)")
      .argParser((v) => {
        if (!/^[123]$/.test(v)) throw new InvalidArgumentError("give 1, 2 or 3");
        return Number(v);
      })
      .conflicts(["since"]),
  )
  .addOption(
    new Option("--focus <path or words>", 'agents read only this file or directory, or what has to do with these words, e.g. src/billing or "password reset"; also what they read before').conflicts([
      "since",
      "readAll",
    ]),
  )
  .addOption(backendOpt())
  .addOption(new Option("--min-severity <level>", "exit non-zero only for findings at or above this").choices(Severity.options).default("medium"))
  .option("--history", "also look for secrets in every commit, including deleted files (slow on large repositories)")
  .option("--image <ref...>", "also scan built container images with trivy: a name, or a file made by docker save")
  .option("--json", "print open findings as JSON")
  .addOption(
    new Option("--since <base>", "for pull requests: report and fail only on what was added since this branch or commit; reads settings from there, runs no agent, keeps no record").conflicts([
      "baseline",
      "includeBaseline",
      "history",
      "image",
    ]),
  )
  .option("--sarif <file>", "also write the findings that count to this file, e.g. for GitHub's Security tab")
  .option("--baseline", "record every open finding as known debt: later scans fail only on new findings (for legacy projects)")
  .option("--include-baseline", "count baseline findings in the exit code too")
  .action((o) => main(async () => (await import("./commands/scan.js")).scan(root(), o)));

program
  .command("triage")
  .description(
    "check the findings of another tool or tester: those that name a place in this code go into the ledger, and an agent tries to disprove each; exits 2 when some stay open, 1 when nothing could be read",
  )
  .argument("<[kind:]path...>", "files or folders: SARIF, CSV, PDF, Word (.docx), Markdown, text or HTML")
  .addOption(backendOpt())
  .option("--no-verify", "only add them to the ledger")
  .addOption(new Option("--min-severity <level>", "exit non-zero only for findings at or above this").choices(Severity.options).default("medium"))
  .action((files: string[], o) => main(async () => (await import("./commands/triage.js")).triage(root(), files, o)));

program
  .command("validate")
  .description("try open findings in a real browser on a test copy of your app (needs browser.start in .levi/config.yaml); exits 2 when one was shown to work, 1 when nothing could be tried")
  .argument("[ids...]", "finding fingerprints (or prefixes); default: the most severe ones that show in a browser")
  .addOption(backendOpt())
  .option("--max <n>", "at most this many findings", (v) => Number(v))
  .action((ids: string[], o) => main(async () => (await import("./commands/validate.js")).validate(root(), ids, o)));

program
  .command("status")
  .description("what is open, which of levi's branches wait for you, and what to do next; reads only")
  .option("--json", "machine-readable output")
  .action((o) => main(async () => (await import("./commands/status.js")).status(root(), o)));

program
  .command("findings")
  .description("say where findings and reports are kept, or move them: private (.levi/private/, never in git; the default) or shared (.levi/, to commit)")
  .addArgument(new Argument("[where]", "where to keep them from now on").choices(["private", "shared"]))
  .action((where?: "private" | "shared") => main(async () => (await import("./config/findings-store.js")).findingsStore(new ProjectState(root()), where && (where === "private" ? "local" : "repo"))));

program
  .command("next")
  .description("the next step of check, plan, fix and pull request, for a coding agent that runs levi for you: what to tell you, what to ask you and the exact command; reads only")
  .option("--json", "machine-readable output")
  .option("--show", "print the plan, or what came of it, in plain words; marked as data, because it quotes the project")
  .option("--wait <seconds>", "first wait up to this long for a running levi command to end (at most 600)", (v) => Number(v))
  .option("--without-scanners", "go on although scanners are missing")
  .action((o) => main(async () => (await import("./commands/next.js")).next(root(), o)));

program
  .command("undo")
  .description("delete one of levi's branches here and close its open pull request; shows both and asks first")
  .argument("[branch]", "default: levi's only branch, else it asks")
  .option("-y, --yes", "do not ask")
  .action((branch: string | undefined, o) => main(async () => (await import("./commands/undo.js")).undo(root(), branch, o)));

const hook = program.command("hook").description("check for secrets and new packages before every commit");
hook
  .command("install")
  .description("add the check to this repository's pre-commit hook, on this computer only")
  .action(() => main(async () => (await import("./commands/hook.js")).hookInstall(root())));
hook
  .command("remove")
  .description("take levi's pre-commit hook away")
  .action(() => main(async () => (await import("./commands/hook.js")).hookRemove(root())));
hook
  .command("run")
  .description("the check itself: secrets in staged files (gitleaks), and the gate for changed packages; no agent")
  .action(() => main(async () => (await import("./commands/hook.js")).hookRun(root())));

program
  .command("editor")
  .description('teach Claude Code, Codex, opencode and Cursor to run levi for you in this project: ask "is this safe to ship?" or "check and fix this with levi"')
  .addOption(new Option("--only <editor>", "only this one").choices(["claude", "codex", "cursor"]))
  .option("--force", "replace files that are different")
  .option("-y, --yes", "do not ask")
  .action((o) => main(async () => (await import("./commands/editor.js")).editor(root(), { ...o, ...unasked() })));

program
  .command("incident")
  .description('a package turned out to be bad: is or was it here, since when, which CI secrets could it read, and what to do; exits 2 when it is or was here, 1 when a "no" is not certain')
  .argument("<advisory-or-package>", "MAL-…, GHSA-… or CVE-…, or a package as for `levi deps search`: name, name@version, 'name@>=1 <2'")
  .option("--repo <dir...>", "look in these directories as well")
  .option("--json", "machine-readable output")
  .action((what: string, o) => main(async () => (await import("./commands/incident.js")).incident(root(), what, o)));

program
  .command("watch")
  .description("has a package you already use been reported as malware? Quick, for every day; runs no scanner and no agent; exits 3 on malware, 1 when a lockfile or report could not be read")
  .option("--repo <dir...>", "check these directories as well")
  .option("--json", "machine-readable output")
  .action((o) => main(async () => (await import("./commands/watch.js")).watch(root(), o)));

const tooling = program
  .command("tooling")
  .description("skills, MCP servers and hooks that this project gives to coding agents: which are approved, new or changed; exits 2 when approvals are in use and something is not approved")
  .option("--json", "machine-readable output")
  .action((o) => main(async () => (await import("./commands/tooling.js")).toolingList(root(), o)));
tooling
  .command("approve")
  .description("an agent reads each new or changed one and says what it can do; you choose what to approve, and `levi scan` reports every later change")
  .addOption(backendOpt())
  .option("--no-agent", "do not ask an agent; show only what levi's own rules find")
  .option("-y, --yes", "approve everything that has no warning, without asking")
  .action((o) => main(async () => (await import("./commands/tooling.js")).toolingApprove(root(), o)));

const ci = program.command("ci").description("run levi in GitHub Actions, and have your pipelines reviewed");
ci.command("review")
  .description(
    "an agent follows secrets, tokens and outside input through your pipelines and the scripts they start; writes a report, changes nothing; exits 2 on findings, 1 when it did not cover everything",
  )
  .addOption(backendOpt())
  .addOption(new Option("--min-severity <level>", "exit non-zero only for findings at or above this").choices(Severity.options).default("medium"))
  .option("--json", "print findings as JSON")
  .action((o) => main(async () => (await import("./commands/ci-review.js")).ciReview(root(), o)));
ci.command("init")
  .description("write .github/workflows/levi.yml: checks what a pull request adds, without an agent or secrets; shows the file and asks first")
  .option("--source <owner/name[@tag]>", "repository on github.com that the workflow installs levi from; pinned to its commit of today")
  .option("--code-scanning", "also scan the main branch on every push, for GitHub's Security tab")
  .option("--weekly", "also write levi-weekly.yml: an agent fixes what it can and opens a draft PR (costs money; needs the secret ANTHROPIC_API_KEY)")
  .option("--daily", "also write levi-daily.yml: every day, has a package you already use been reported as malware? (`levi watch`; no agent, no secrets)")
  .option(
    "--harden-runner",
    "start every job with StepSecurity's Harden-Runner in audit mode: it records which addresses a job contacts and sends that to StepSecurity (free for public repositories on GitHub's runners)",
  )
  .option("--max-minutes <n>", "with --weekly: start no new fixes after this many minutes (default: 30)", (v) => Number(v))
  .option("--force", "replace workflows that are different")
  .option("-y, --yes", "do not ask")
  .action((o) => main(async () => (await import("./commands/ci-init.js")).ciInit(root(), { ...o, ...unasked() })));

program
  .command("chat")
  .description("ask an agent about this project, its findings or security in general (read-only)")
  .argument("[question...]", "answer this one question and exit; omit for an interactive chat")
  .addOption(backendOpt())
  .action((words: string[], o) => main(async () => (await import("./commands/chat.js")).chat(root(), words.join(" ").trim() || undefined, o)));

program
  .command("fix")
  .description("patch open findings in a worktree: rescan, test and blind-review every patch before committing")
  .argument("[fingerprints...]", "only these findings (prefix match)")
  .addOption(backendOpt())
  .addOption(new Option("--min-severity <level>").choices(Severity.options))
  .option("--max <n>", "max findings this run", (v) => Number(v))
  .option("--pr", "push the branch and open a draft PR (gh)")
  .option("--no-pr", "push nothing, also with --auto or output.draftPr")
  .option("--keep-worktree", "leave the worktree on disk for inspection")
  .action((ids: string[], o) => main(async () => (await import("./commands/fix.js")).fix(root(), { ...o, ...autoPr(o), ids })));

program
  .command("pr")
  .description("push a branch levi made (or another one you name) and open a draft pull request that explains each fix, or update the one that is open; shows it and asks first, never merges")
  .argument("[branch]", "default: the current branch if levi made it, else levi's only branch, else it asks")
  .option("--base <branch>", "branch to merge into (default: origin's default branch)")
  .option("--title <text>", "title of the pull request (default: from the commits)")
  .option("--new", "open a new one also when an earlier one was closed, or when an open one fixes the same and would be updated")
  .option("--approve <commit>", "without asking, but only if the branch is at this commit (the command is in `levi next`)")
  .option("-y, --yes", "do not ask")
  .action((branch: string | undefined, o) => main(async () => (await import("./commands/pr.js")).pr(root(), branch, { ...o, ...unasked() })));

const deps = program
  .command("deps")
  .description("update vulnerable (and optionally outdated) dependencies through the supply-chain gate")
  .option("--outdated", "also consider outdated dependencies, not only vulnerable ones")
  .option("--latest", "with --outdated: go to latest instead of the newest version in range")
  .option("--dry-run", "gate only; apply nothing")
  .option("--test", "run the test command on the updated branch")
  .addOption(backendOpt())
  .option("--pr", "push the branch and open a draft PR (gh)")
  .option("--no-pr", "push nothing, also with --auto or output.draftPr")
  .option("--json", "print decisions as JSON")
  .action((o) => main(async () => (await import("./commands/deps.js")).deps(root(), { ...o, ...autoPr(o), apply: !o.dryRun, outdated: !!o.outdated, latest: !!o.latest, test: !!o.test })));

/** `deps` itself takes the options its subcommands share with it (`deps search x --json`): give them back. */
const shared = <T extends object>(o: T): T => ({ ...o, ...deps.opts() });

deps
  .command("check")
  .description("gate specific package versions, e.g. pkg:npm/lodash@4.17.21 pkg:pypi/requests@2.32.3")
  .argument("<purls...>")
  .addOption(backendOpt())
  .option("--no-agent", "deterministic gate only")
  .option("--json", "print decisions as JSON")
  .action((purls: string[], o) => main(async () => (await import("./commands/deps.js")).depsCheck(root(), purls, shared(o))));

deps
  .command("install")
  .alias("add")
  .description("add npm or PyPI packages: gates them and everything they pull in first, then installs without install scripts; exits 3 on block, 2 on hold")
  .argument("<packages...>", "name (newest version past the cooldown), name@version, npm:name, pypi:name or a purl")
  .option("-D, --dev", "add as a development dependency")
  .option("--dry-run", "check everything; change and install nothing")
  .addOption(backendOpt())
  .option("--no-agent", "deterministic gate only: unclear cases are held")
  .option("--json", "print decisions as JSON")
  .action((packages: string[], o) => main(async () => (await import("./commands/deps-install.js")).depsInstall(root(), packages, shared(o))));

deps
  .command("diff")
  .description("gate every package a branch or pull request adds or changes, and hold what a manifest asks for without a lockfile; exits 3 on block, 2 on hold (for CI)")
  .argument("<base>", "branch, tag or commit to compare with, e.g. origin/main")
  .option("--head <ref>", "check this commit instead of the working tree")
  .addOption(backendOpt())
  .option("--no-agent", "deterministic gate only: unclear cases are held")
  .option("--json", "print decisions as JSON")
  .action((base: string, o) => main(async () => (await import("./commands/deps-diff.js")).depsDiff(root(), base, shared(o))));

deps
  .command("search")
  .description("are we affected? Look for packages in all lockfiles and SBOMs, offline; exits 2 when found, 1 when something could not be searched")
  .argument("[packages...]", "name, name@version, 'name@>=1 <2', npm:name, @scope/* or a purl")
  .option("--file <list>", "read packages from a file, one per line (or the first column of a CSV)")
  .option("--repo <dir...>", "search these directories as well")
  .option("--json", "print matches as JSON")
  .action((packages: string[], o) => main(async () => (await import("./commands/deps-search.js")).depsSearch(root(), packages, shared(o))));

deps
  .command("sbom")
  .description("compare two SBOMs (CycloneDX or SPDX JSON), or one with the lockfiles; exits 2 when they differ")
  .argument("<old>", "the earlier SBOM")
  .argument("[new]", "the later SBOM (default: what the lockfiles say now)")
  .option("--json", "print the differences as JSON")
  .action((a: string, b: string | undefined, o) => main(async () => (await import("./commands/deps-search.js")).depsSbom(root(), a, b, shared(o))));

deps
  .command("sbom-sign")
  .description("sign an SBOM with an SSH key (writes <file>.sig; nothing is sent anywhere)")
  .argument("<file>", "CycloneDX or SPDX JSON")
  .requiredOption("--key <file>", "private key, or the public key of one in your ssh agent")
  .action((f: string, o) => main(async () => (await import("./deps/sbom-sign.js")).signSbom(root(), f, o.key)));

deps
  .command("sbom-verify")
  .description("check who signed an SBOM and that it is unchanged; exits 3 when that does not hold")
  .argument("<file>", "the SBOM; its signature is <file>.sig")
  .requiredOption("--signers <file>", 'who you trust: lines of "name key-type key" (ssh-keygen\'s allowed signers)')
  .option("--signature <file>", "signature file")
  .action((f: string, o) => main(async () => (await import("./deps/sbom-sign.js")).verifySbom(root(), f, o.signers, shared(o))));

program
  .command("report")
  .description("print the findings ledger: open findings, SLA, OWASP Top 10 / ASVS breakdown")
  .option("--progress", "add time to fix, dependency freshness (asks the registries) and SBOM coverage")
  .option("--json", "raw ledger JSON; with --progress only those measures")
  .action((o) =>
    main(async () => {
      const state = new ProjectState(root());
      const ledger = state.ledger();
      // As the project and the threat model are now.
      if (state.exists()) (await import("./triage/cvss.js")).scoreFindings(ledger, state.project(), state.threatModel());
      const pr = o.progress ? await import("./report/progress.js") : null;
      const measures = pr && (await pr.progress(root(), ledger));
      if (o.json) console.log(JSON.stringify(measures ?? ledger, null, 2));
      else console.log((await import("./report/markdown.js")).ledgerReport(ledger, `levi report — ${path.basename(root())}`, measures ? pr!.progressSection(measures) : []));
    }),
  );

program
  .command("logs")
  .description("show event logs of earlier runs: what ran, what each agent was asked, said and called")
  .argument("[run]", "run id (or a unique part of it), or 'latest'; omit to list runs")
  .option("-f, --follow", "keep printing new events (watch a run from another terminal)")
  .option("--full", "print prompts, replies and tool results in full")
  .option("-a, --agent <n>", "only this agent invocation", (v) => Number(v))
  .option("-t, --type <types>", "only these event types, comma-separated (e.g. agent.text,tool.call)")
  .option("--json", "raw JSONL events")
  .action((run: string | undefined, o) => main(async () => (await import("./commands/logs.js")).logs(root(), run, o)));

program
  .command("mcp")
  .description("run the levi MCP server for one agent role (used by the claude-code, codex, opencode, cursor, grok and antigravity backends)")
  .addOption(new Option("--role <role>").choices(Role.options).makeOptionMandatory())
  .option("--root <dir>", "directory the agent works in", process.cwd())
  .option("--state <dir>", "repo holding .levi/ (defaults to --root)")
  .option("--all", "also expose read/search/edit tools (for MCP clients without their own)")
  .option("--max-turns <n>", "the agent's turn limit: tool results say when it comes close (set by levi)", (v) => Number(v))
  .option("--ready <file>", "create this file once the agent has the list of tools (set by levi)")
  .option("--events <file>", "append tool events to this run's event log (set by levi)")
  .option("--run <id>", "run id for --events")
  .option("--agent <n>", "agent id for --events", (v) => Number(v))
  .option("--run-start <ms>", "the run's start time, epoch ms", (v) => Number(v))
  .action((o) =>
    main(async () => {
      if (o.events && o.run) joinEvents({ file: o.events, run: o.run, agent: o.agent, started: o.runStart });
      const { startMcpServer } = await import("./mcp/server.js");
      await startMcpServer({ role: o.role, root: path.resolve(o.root), stateRoot: path.resolve(o.state ?? o.root), all: o.all, maxTurns: o.maxTurns, ready: o.ready });
      return new Promise<never>(() => {}); // serve until stdin closes
    }),
  );

program.addHelpText(
  "after",
  `
Getting started:
  levi go                      the easy way: check, fix and offer a pull request
  levi doctor                  check that scanners and an agent are ready
  levi init                    set up this project
  levi scan                    find problems
  levi chat                    ask about the project or its findings
  levi fix                     patch findings on a new branch
  levi deps --dry-run          see which dependency updates pass the gate

Details for one command: levi help <command>`,
);

await program.parseAsync();
