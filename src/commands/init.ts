import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { run, which } from "../util/exec.js";
import { checkbox, confirm, input, select } from "@inquirer/prompts";
import type { z } from "zod";
import type { AgentTask, Backend as AgentBackend } from "../agents/backend.js";
import { backendFor, candidates, withLightModel } from "../agents/router.js";
import { extractJson } from "../agents/parse.js";
import { threatGapPrompt, threatModelPrompt, threatModelSystem, threatUpdateSystem } from "../agents/prompts.js";
import { type BackendName, Config, DepPolicy, Exposure, type PriorReports, type ProjectFacts, type ReportKind, Suppressions, ThreatModel } from "../config/schema.js";
import { analyzeCi, type CiReport, ciSummary } from "../detect/cicd.js";
import { factsDigest, priorFindingsDigest } from "../reports/ingest.js";
import { expandSource, mergeAdditions, needsAgent as readsWithAgent, parseSource, readSources, type Source } from "./context-add.js";
import { ProjectState } from "../config/state.js";
import { setupAgent } from "./agent-setup.js";
import { writeContextPack } from "../context/pack.js";
import { securityHistory } from "../context/security-history.js";
import { trustValue } from "../config/user.js";
import { detectStack, detectTestFileCommand } from "../detect/stack.js";
import { headCommit, isGitRepo } from "../git/worktree.js";
import { exposureLabel, renderThreatModel } from "../report/threat-model-md.js";
import { agentBadge, agentTarget } from "../util/agent-ui.js";
import { exposureFromHints, exposureHints, hintText } from "../detect/exposure.js";
import { unignoredDependencyDirs } from "../util/gitignore.js";
import { bold, dim, log } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import { canAsk } from "../util/ask.js";

/**
 * auto: the agent drafts everything from the code, no questions.
 * guided: the agent drafts, then you confirm its answers in the interview.
 * interview: you answer the questions, no agent.
 */
export type InitMode = "auto" | "guided" | "interview";

/** Public on GitHub, asked with your gh login. False also when it cannot be told. */
async function isPublicRepo(root: string): Promise<boolean> {
  if (!(await which("gh")) || !(await run("git", ["config", "--get", "remote.origin.url"], { cwd: root, timeoutMs: 10_000 })).stdout.trim()) return false;
  const r = await run("gh", ["repo", "view", "--json", "visibility", "--jq", ".visibility"], { cwd: root, timeoutMs: 15_000, keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"] });
  return r.exitCode === 0 && r.stdout.trim() === "PUBLIC";
}

export interface InitOptions {
  backend?: BackendName;
  /** Unset: ask at a terminal, else auto. */
  mode?: InitMode;
  /** false = --no-agent (interview only). */
  agent?: boolean;
  /** false = --no-interview (auto). */
  interview?: boolean;
  render?: boolean;
  /** Who can reach the system, when the owner says so on the command line. */
  exposure?: z.infer<typeof Exposure>;
  /** Earlier security reports to read in, as "[kind:]path-or-link". */
  report?: string[];
}

export async function init(root: string, opts: InitOptions): Promise<void> {
  const state = new ProjectState(root);

  if (opts.render) {
    const tm = state.threatModel();
    if (!tm) throw new Error("no .levi/threat-model.yaml to render");
    state.writeText("threat-model.md", renderThreatModel(tm, state.project(), { reports: state.priorReports().reports, detailed: state.config().reports.store === "repo" }));
    log.ok("rendered .levi/threat-model.md");
    return;
  }

  const inGit = await isGitRepo(root);
  if (!inGit) log.warn("not a git repository: scan works without its .gitignore (dependency folders such as node_modules are skipped), but fix/deps need git worktrees");
  const tty = canAsk();
  const picked = resolveMode(opts, tty);
  let mode: InitMode = picked === "ask" ? await askMode(state.threatModel() !== null) : picked;
  if (picked === "auto" && !opts.mode && opts.interview !== false) log.info(`${process.stdin.isTTY ? "--auto" : "no terminal"}: auto mode (the agent drafts, no questions)`);
  state.ensure();
  if (inGit) await checkGitignore(root, tty && mode !== "auto");

  // 1. Detect the stack (reads files only, runs nothing from the repo)
  log.step("detecting stack");
  const detected = detectStack(root);
  let project: ProjectFacts = detected;
  try {
    const prev = state.project();
    // Keep what the owner confirmed before; refresh what detection owns.
    project = {
      ...detected,
      exposure: prev.exposure,
      exposureEvidence: prev.exposureEvidence,
      dataSensitivity: prev.dataSensitivity,
      authModel: prev.authModel,
      deployTarget: prev.deployTarget,
      asvsLevel: prev.asvsLevel,
      profileBy: prev.profileBy,
      description: prev.description || detected.description,
      testCommand: prev.testCommand ?? detected.testCommand,
    };
  } catch {
    /* first run */
  }
  log.ok(`${project.languages.join(", ") || "no known languages"}${project.frameworks.length ? ` · ${project.frameworks.join(", ")}` : ""} · ecosystems: ${project.ecosystems.join(", ") || "none"}`);

  // 1b. Existing CI/CD: what it already does for security
  const ci = analyzeCi(root);
  project.ciSecurity = summarizeCi(ci);
  reportCi(ci);

  // 1c. Who can reach it? Deployment files often tell.
  const found = exposureHints(root);
  const hints = found.map(hintText);
  // Earlier versions guessed "internet" from the web framework alone: not an answer.
  if (project.profileBy === "detected" && !project.exposureEvidence.length) project = { ...project, exposure: "unknown" };

  // 2. Config files (only created if missing; never overwritten)
  // Edit and save the repo's own config; agents run with the effective one (state.config()).
  const cfg: Config = state.exists() ? state.repoConfig() : Config.parse({});
  if (!cfg.fix.testCommand && project.testCommand) cfg.fix.testCommand = project.testCommand;
  if (!cfg.fix.regressionTests.fileCommand) cfg.fix.regressionTests.fileCommand = detectTestFileCommand(root, cfg.fix.testCommand);
  state.saveConfig(cfg);
  if (!existsSync(state.p("dep-policy.yaml"))) state.saveDepPolicy(DepPolicy.parse({}));
  if (!existsSync(state.p("suppressions.yaml"))) state.saveSuppressions(Suppressions.parse({}));

  // Before anything runs an agent, so the choice applies to this run too.
  if (tty && mode !== "auto") await setupAgent(state.config(), opts.backend);
  await reportAgents(state.config(), opts.backend);

  let backend: AgentBackend | null | undefined; // undefined = not tried yet
  const getBackend = async (): Promise<AgentBackend | null> => {
    if (backend !== undefined) return backend;
    if (mode === "interview") return (backend = null);
    try {
      backend = await backendFor("threat-model", state.config(), { override: opts.backend });
    } catch (e) {
      log.warn(`no agent backend: ${(e as Error).message}`);
      backend = null;
    }
    return backend;
  };
  // No agent to draft with: at a terminal, the interview is the way to fill in the profile.
  if (mode !== "interview" && !state.threatModel() && !(await getBackend()) && tty) {
    log.warn("continuing with the interview only");
    mode = "interview";
  }
  const interactive = mode !== "auto" && tty;

  // 2b. Earlier security testing: pentest, bug bounty, agentic testing reports
  const prior = await collectPriorReports(root, state, cfg, opts.report ?? [], interactive, getBackend);

  // 3. Bootstrap the threat model from code
  const commit = await headCommit(root);
  let owner: string | undefined;
  let draftFailed = false;
  let tm: ThreatModel | null = state.threatModel();
  // Saved without a draft (no agent then, or it failed): nothing in it to keep.
  if (tm && mode !== "interview" && isEmptyThreatModel(tm, project.description)) {
    owner = tm.provenance.owner;
    tm = null;
    log.info("the saved threat model is empty: drafting a new one");
  }
  let backendName: string | undefined;
  if (mode !== "interview" && !tm) {
    try {
      const backend = await getBackend();
      if (!backend) throw new Error("no backend available (see `levi doctor`)");
      backendName = backend.name;
      log.step(`drafting the threat model from the code with ${agentBadge(backend.name)} (this can take a few minutes)`);
      const draft = await draftThreatModel(root, state, state.config(), project, backend.run.bind(backend), commit, backend.name, prior, ci, hints);
      tm = draft.tm;
      project = applyProfile(project, draft.profile);
      log.ok(`draft has ${tm.threats.length} threats, ${tm.openQuestions.length} open questions`);
      if (project.profileBy === "agent")
        log.info(`  profile from the code: ${project.exposure}, data ${project.dataSensitivity.join("/") || "unspecified"}, ASVS L${project.asvsLevel}${interactive ? " (confirm it below)" : ""}`);
    } catch (e) {
      draftFailed = true;
      log.warn(`could not draft the threat model with an agent: ${(e as Error).message}`);
    }
  } else if (tm) {
    log.info("existing threat model kept (delete .levi/threat-model.yaml to redraft)");
    if (prior.added > 0) log.info("  to fold the new sources into it without a redraft, add them with `levi context add`");
  }
  tm ??= ThreatModel.parse({
    system: project.name,
    context: project.description || NO_CONTEXT,
    provenance: { mode: "interview", date: today(), commit },
  });
  if (owner) tm.provenance.owner ??= owner;

  if (opts.exposure) project = { ...project, exposure: opts.exposure, exposureEvidence: ["stated by the owner"] };
  else if (project.exposure === "unknown" && found.length) project = { ...project, exposure: exposureFromHints(found) ?? "unknown", exposureEvidence: hints };

  // 4. Interview the owner
  if (interactive) {
    ({ project, tm } = await interview(root, project, tm, cfg, hints));
    state.saveConfig(cfg);
  } else if (mode === "interview") {
    log.warn("stdin is not a terminal: skipping the interview (run `levi init` in a terminal to answer it)");
  }

  log.info(`exposure: ${bold(exposureLabel(project.exposure))}`);
  if (project.exposure === "unknown") log.warn("could not tell whether this is public or internal: run `levi init --exposure internet` or `--exposure internal`");
  if (backendName && interactive) tm.provenance.mode = "bootstrap-then-interview";
  state.saveProject(project);
  // Nobody answered and the agent failed: an empty threat model would look like a finished one.
  if (draftFailed && !interactive) {
    log.ok("wrote .levi/{config,dep-policy,project,suppressions}.yaml");
    log.warn("there is no threat model yet: run `levi init` again when the agent works (`levi doctor`)");
  } else {
    state.saveThreatModel(tm);
    state.writeText("threat-model.md", renderThreatModel(tm, project, { reports: prior.reports, detailed: cfg.reports.store === "repo" }));
    log.ok("wrote .levi/{config,dep-policy,project,threat-model,suppressions}.yaml and threat-model.md");
  }
  try {
    await writeContextPack(root, { agentsMd: false });
    log.ok(`wrote .levi/SECURITY_CONTEXT.md (\`levi context --agents-md\` adds it to AGENTS.md / CLAUDE.md for coding agents)`);
  } catch (e) {
    log.warn(`security context not written: ${(e as Error).message}`);
  }
  log.info(
    `\nNext: ${bold("levi scan")}, then ${bold("levi fix")} and ${bold("levi deps")}. Commit .levi/ to share the settings, profile and threat model; findings and reports ${state.shared ? "are committed with it (`levi findings private` changes that)" : "stay in .levi/private/, out of git"}.`,
  );
  if (await isPublicRepo(root))
    log.warn("this repository is public: read .levi/threat-model.yaml, threat-model.md, SECURITY_CONTEXT.md and suppressions.yaml before you commit them. They name open threats and accepted risks");
}

/**
 * Dependency folders, at any depth, that nobody put in .gitignore. levi skips them either way; at a
 * terminal it offers to add them, because git and other tools do not.
 */
export async function checkGitignore(root: string, ask: boolean): Promise<void> {
  const dirs = unignoredDependencyDirs(root);
  if (dirs.length === 0) return;
  const shown = `${dirs
    .slice(0, 5)
    .map((d) => JSON.stringify(`${d}/`))
    .join(", ")}${dirs.length > 5 ? ` and ${dirs.length - 5} more` : ""}`;
  log.warn(`not in .gitignore: ${shown}. levi does not scan their untracked files`);
  // Names from levi's own list, so nothing from the repository is written as a pattern.
  const patterns = [...new Set(dirs.map((d) => `${path.posix.basename(d)}/`))].sort();
  if (!ask || !(await confirm({ message: `Add ${patterns.join(", ")} to .gitignore? (applies at every depth)`, default: true }))) {
    log.info(`  add to .gitignore: ${patterns.join(" ")}`);
    return;
  }
  try {
    const file = confineWrite(root, ".gitignore");
    const old = existsSync(file) ? readFileSync(file, "utf8") : "";
    writeFileNoFollow(file, `${old}${old && !old.endsWith("\n") ? "\n" : ""}${patterns.join("\n")}\n`);
    log.ok(`added ${patterns.join(", ")} to .gitignore`);
  } catch (e) {
    log.warn(`.gitignore not changed: ${(e as Error).message}`);
  }
}

/** Says which agent and model levi will use, whether they were chosen or defaulted. */
async function reportAgents(cfg: Config, override?: BackendName): Promise<void> {
  for (const [label, role] of [
    ["agent", "threat-model"],
    ["light tasks", "verify"],
  ] as const) {
    const name = override ?? (await candidates(role, cfg))[0];
    if (!name) {
      log.warn(`${label}: no agent available (see \`levi doctor\`)`);
      continue;
    }
    const light = role === "verify" && cfg.agents.mode !== "single" && !override;
    const { model, where } = agentTarget(name, light ? withLightModel(name, cfg) : cfg);
    log.info(`${label}: ${agentBadge(name)} · model ${model ?? "the agent's own default"} · ${where}`);
  }
}

const NO_CONTEXT = "Describe what this system does, who uses it and where it runs.";

/** What levi saves when nobody drafted anything. One that a person has filled in, even in part, does not count. */
export function isEmptyThreatModel(tm: ThreatModel, description = ""): boolean {
  const lists = [tm.assets, tm.entryPoints, tm.threats, tm.deprioritized, tm.mitigations, tm.openQuestions];
  return tm.provenance.mode === "interview" && (tm.context === NO_CONTEXT || (!!description && tm.context === description)) && lists.every((l) => l.length === 0);
}

const today = () => new Date().toISOString().slice(0, 10);

/** The mode from --mode or the older flags; "ask" when the owner is at a terminal and chose nothing. */
export function resolveMode(opts: Pick<InitOptions, "mode" | "agent" | "interview">, tty: boolean): InitMode | "ask" {
  if (opts.mode) return opts.mode;
  if (opts.agent === false) return "interview";
  if (opts.interview === false) return "auto";
  return tty ? "ask" : "auto";
}

async function askMode(hasThreatModel: boolean): Promise<InitMode> {
  return select<InitMode>({
    message: hasThreatModel ? "How do you want to update levi's view of this project?" : "How do you want to set up levi for this project?",
    default: "guided",
    choices: [
      { name: "Agent, then interview: the agent drafts, you confirm (recommended)", value: "guided" },
      { name: "Auto: the agent sets everything up from the code, no questions", value: "auto" },
      { name: "Interview only: you answer the questions, no agent", value: "interview" },
    ],
  });
}

const DATA_KINDS = ["none", "internal", "pii", "financial", "health", "secrets"] as const;
type DataKind = (typeof DATA_KINDS)[number];

export interface AgentProfile {
  exposure?: z.infer<typeof Exposure>;
  exposureEvidence?: string[];
  dataSensitivity?: DataKind[];
  authModel?: string;
  deployTarget?: string;
  asvsLevel?: 1 | 2 | 3;
}

/** Reads the agent's "profile" leniently: a bad field is dropped, not fatal. */
export function parseProfile(raw: unknown): AgentProfile {
  if (!raw || typeof raw !== "object") return {};
  const r = raw as Record<string, unknown>;
  const text = (v: unknown) => (typeof v === "string" ? v.replace(/\s+/g, " ").trim().slice(0, 120) : "");
  const out: AgentProfile = {};
  const e = Exposure.safeParse(r.exposure);
  if (e.success && e.data !== "unknown") out.exposure = e.data;
  const why = Array.isArray(r.exposureEvidence) ? r.exposureEvidence.map(text).filter(Boolean).slice(0, 6) : [];
  if (out.exposure && why.length) out.exposureEvidence = why;
  if (Array.isArray(r.dataSensitivity)) {
    const d = [...new Set(r.dataSensitivity.filter((x): x is DataKind => (DATA_KINDS as readonly unknown[]).includes(x)))];
    if (d.length) out.dataSensitivity = d;
  }
  if (text(r.authModel)) out.authModel = text(r.authModel);
  if (text(r.deployTarget)) out.deployTarget = text(r.deployTarget);
  const lvl = Number(r.asvsLevel);
  if (lvl === 1 || lvl === 2 || lvl === 3) out.asvsLevel = lvl;
  return out;
}

/** Fills the profile from the agent's reading, unless the owner already answered. */
export function applyProfile(project: ProjectFacts, p: AgentProfile): ProjectFacts {
  if (project.profileBy === "owner" || Object.keys(p).length === 0) return project;
  return { ...project, ...p, profileBy: "agent" };
}

async function draftThreatModel(
  root: string,
  state: ProjectState,
  cfg: Config,
  project: ProjectFacts,
  runAgent: (t: AgentTask) => Promise<{ text: string }>,
  commit: string | undefined,
  backend: string,
  prior: { reports: PriorReports["reports"] },
  ci: CiReport,
  exposure: string[],
): Promise<{ tm: ThreatModel; profile: AgentProfile }> {
  const task: AgentTask = {
    role: "threat-model",
    system: threatModelSystem(),
    prompt: threatModelPrompt(project, {
      ci: ciSummary(ci),
      ciFindings: ci.findings.length,
      priorFindings: priorFindingsDigest(prior.reports),
      facts: factsDigest(prior.reports),
      exposure,
      history: await securityHistory(root),
    }),
    ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
    stateRoot: root,
  };
  let last = "";
  for (let attempt = 0; attempt < 2; attempt++) {
    const { text } = await runAgent(attempt === 0 ? task : { ...task, prompt: `${task.prompt}\n\nYour previous JSON was invalid:\n${last}\nReturn the corrected JSON only.` });
    try {
      const raw = extractJson(text) as Record<string, unknown>;
      const parsed = ThreatModel.safeParse({ ...raw, provenance: { mode: "bootstrap", date: today(), commit, backend } });
      if (parsed.success) return { tm: await fillGaps(parsed.data, task, runAgent), profile: parseProfile(raw.profile) };
      last = parsed.error.issues
        .slice(0, 10)
        .map((i) => `${i.path.join(".")}: ${i.message}`)
        .join("\n");
    } catch (e) {
      last = (e as Error).message;
    }
  }
  throw new Error(`agent output did not match the threat-model schema: ${last}`);
}

/** Entry points that no threat names, and that were not set aside either. */
export function withoutThreat(tm: ThreatModel): ThreatModel["entryPoints"] {
  const plainly = (s: string) => s.toLowerCase().replace(/\W+/g, " ").trim();
  const said = [...tm.threats.flatMap((t) => [t.threat, ...t.surface]), ...tm.deprioritized.flatMap((d) => [d.threat, d.reason])].map(plainly).filter(Boolean);
  return tm.entryPoints.filter((e) => {
    const name = plainly(e.name);
    return name && !said.some((s) => s.includes(name) || (s.length > 5 && name.includes(s)));
  });
}

/** One more question when entry points have no threat. The answer only adds; without one the draft stands. */
async function fillGaps(tm: ThreatModel, task: AgentTask, runAgent: (t: AgentTask) => Promise<{ text: string }>): Promise<ThreatModel> {
  const missing = withoutThreat(tm);
  if (!missing.length) return tm;
  log.info(`no threat for ${missing.length} of ${tm.entryPoints.length} entry points: asking about ${missing.length === 1 ? "it" : "them"}`);
  try {
    const { text } = await runAgent({ ...task, system: threatUpdateSystem(), prompt: threatGapPrompt(tm, missing.slice(0, 15)), label: "entry points without a threat" });
    const { threats } = extractJson(text) as { threats?: unknown };
    const more = mergeAdditions(tm, { threats });
    log.info(`  ${more.threats.length} threat${more.threats.length === 1 ? "" : "s"} added`);
    return more.tm;
  } catch (e) {
    log.warn(`  nothing added: ${(e as Error).message.split("\n")[0]}`);
    return tm;
  }
}

async function interview(root: string, project: ProjectFacts, tm: ThreatModel, cfg: Config, hints: string[] = []): Promise<{ project: ProjectFacts; tm: ThreatModel }> {
  log.info(bold("\nA few questions the code can't answer (Enter keeps the default):\n"));
  const why = project.exposureEvidence.length ? project.exposureEvidence : hints;
  if (why.length) log.info(dim(`What the code says about who can reach it:\n${why.map((h) => `  - ${h}`).join("\n")}`));
  const guess = project.exposure;
  project.exposure = await select({
    message: "Is this a public-facing service, or internal / behind a VPN?",
    default: project.exposure,
    choices: [
      { name: "Public-facing: anyone on the internet can reach it", value: "internet" as const },
      { name: "Internal: company network, or behind a VPN or access proxy", value: "internal" as const },
      { name: "Local CLI or desktop tool", value: "local-cli" as const },
      { name: "Library consumed by other code", value: "library" as const },
      { name: "Not sure", value: "unknown" as const },
    ],
  });
  project.exposureEvidence =
    project.exposure === "unknown" ? why : project.exposure === guess && why.length ? [...why.filter((h) => h !== "confirmed by the owner"), "confirmed by the owner"] : ["stated by the owner"];
  project.dataSensitivity = await checkbox({
    message: "What data does it handle?",
    choices: (["pii", "financial", "health", "secrets", "internal", "none"] as const).map((v) => ({
      value: v,
      checked: project.dataSensitivity.includes(v),
    })),
  });
  project.authModel = await input({ message: "How do users authenticate? (e.g. OIDC via Auth0, API keys, none)", default: project.authModel });
  project.deployTarget = await input({ message: "Where does it run? (e.g. AWS ECS, Vercel, on-prem k8s)", default: project.deployTarget });
  project.asvsLevel = await select({
    message: "OWASP ASVS 5.0 target level?",
    default: project.asvsLevel,
    choices: [
      { name: "L1 — baseline, most apps", value: 1 as const },
      { name: "L2 — apps handling sensitive data (recommended for most business apps)", value: 2 as const },
      { name: "L3 — high-value / high-assurance (finance, health, critical infra)", value: 3 as const },
    ],
  });
  const testCmd = await input({ message: "Test command (used to verify patches)", default: (cfg.fix.testCommand ?? project.testCommand ?? []).join(" ") });
  cfg.fix.testCommand = testCmd.trim() ? testCmd.trim().split(/\s+/) : undefined;
  project.testCommand = cfg.fix.testCommand;
  const fileCmd = await input({
    message: 'Command that runs single test files, "{files}" = the files (blank = whole suite)',
    default: (cfg.fix.regressionTests.fileCommand ?? detectTestFileCommand(root, cfg.fix.testCommand) ?? []).join(" "),
  });
  cfg.fix.regressionTests.fileCommand = fileCmd.trim() ? fileCmd.trim().split(/\s+/) : undefined;
  // You typed (or confirmed) these commands yourself: levi may run them.
  if (cfg.fix.testCommand) trustValue(root, "fix.testCommand", cfg.fix.testCommand);
  if (cfg.fix.regressionTests.fileCommand) trustValue(root, "fix.regressionTests.fileCommand", cfg.fix.regressionTests.fileCommand);

  if (tm.openQuestions.length) {
    log.info(bold("\nThe draft threat model has open questions (blank to skip):\n"));
    const answered: string[] = [];
    const remaining: string[] = [];
    for (const q of tm.openQuestions) {
      const a = (await input({ message: q })).trim();
      if (a) answered.push(`- Q: ${q}\n  A: ${a}`);
      else remaining.push(q);
    }
    tm.openQuestions = remaining;
    if (answered.length) tm.context = `${tm.context}\n\nOwner answers:\n${answered.join("\n")}`;
  }

  if (tm.threats.length) {
    const drop = await checkbox({
      message: "Any drafted threats that do NOT apply? (they move to Deprioritized)",
      choices: tm.threats.map((t) => ({ name: `${t.id} ${t.threat}`, value: t.id })),
    });
    for (const id of drop) {
      const t = tm.threats.find((x) => x.id === id);
      if (t) tm.deprioritized.push({ threat: `${t.id} ${t.threat}`, reason: "owner: does not apply" });
    }
    tm.threats = tm.threats.filter((t) => !drop.includes(t.id));
  }
  project.profileBy = "owner";
  if (await confirm({ message: "Record yourself as the threat-model owner?", default: true })) {
    tm.provenance.owner = await input({ message: "Owner name or team", default: tm.provenance.owner ?? "" });
  }
  return { project, tm };
}

// ---------------------------------------------------------------------------
// CI/CD
// ---------------------------------------------------------------------------

function summarizeCi(ci: CiReport): NonNullable<ProjectFacts["ciSecurity"]> {
  const tooling: Record<string, string[]> = {};
  for (const t of ci.tooling) {
    const tools = (tooling[t.category] ??= []);
    if (!tools.includes(t.tool)) tools.push(t.tool);
  }
  return { providers: ci.providers, tooling, gaps: ci.gaps, findings: ci.findings.length, checkedAt: new Date().toISOString() };
}

const GAP_HINT: Record<string, string> = {
  sast: "no code scanning (opengrep/semgrep/CodeQL)",
  secrets: "no secret scanning (gitleaks/trufflehog)",
  dependencies: "no dependency checks (osv-scanner, dependency-review, Dependabot/Renovate)",
  "supply-chain": "no pipeline hardening (pinned actions + zizmor, Scorecard, provenance)",
  "iac-containers": "no IaC/container scanning (trivy config, checkov, hadolint)",
};

function reportCi(ci: CiReport): void {
  log.step("checking existing CI/CD for security");
  if (ci.providers.length === 0) {
    log.warn("no CI/CD pipelines found: nothing re-checks security on each change (levi scan can run in CI)");
    return;
  }
  log.ok(ciSummary(ci));
  for (const g of ci.gaps) log.warn(`  gap: ${GAP_HINT[g] ?? g}`);
  for (const a of ci.advice) log.info(`  ${a.topic} (not something levi does): ${a.text}`);
  if (ci.findings.length) {
    const bySev = ci.findings.reduce<Record<string, number>>((m, f) => ((m[f.severity] = (m[f.severity] ?? 0) + 1), m), {});
    log.warn(
      `  ${ci.findings.length} pipeline issue(s): ${Object.entries(bySev)
        .map(([k, v]) => `${v} ${k}`)
        .join(", ")} — \`levi scan\` records them (e.g. ${[...new Set(ci.findings.slice(0, 3).map((f) => f.ruleId))].join(", ")})`,
    );
  }
}

// ---------------------------------------------------------------------------
// Earlier security reports
// ---------------------------------------------------------------------------

const KIND_LABEL: Record<ReportKind, string> = {
  pentest: "Penetration test report",
  "bug-bounty": "Bug bounty reports / platform export (HackerOne, Bugcrowd, ...)",
  agentic: "Agentic / AI security testing report (e.g. Artex, XBOW)",
  audit: "Security audit or assessment",
  document: "Other documents about the system (design, architecture, policy, data flows, runbook)",
  other: "Other security findings (SARIF, CSV, notes)",
};

async function collectPriorReports(
  root: string,
  state: ProjectState,
  cfg: Config,
  args: string[],
  interactive: boolean,
  getBackend: () => Promise<AgentBackend | null>,
): Promise<{ reports: PriorReports["reports"]; added: number }> {
  const existing = state.priorReports();
  const queue: Source[] = args.map(parseSource).flatMap(expandSource);

  if (interactive) {
    log.info(bold("\nEarlier security testing\n"));
    if (existing.reports.length) log.info(`  already recorded: ${existing.reports.map((r) => `${r.id} ${r.kind} (${r.findings.length} findings)`).join(", ")}`);
    const kinds = await checkbox<ReportKind>({
      message: "Do you have reports from earlier security testing, or other documents about the system? (space to select, Enter when done)",
      choices: (Object.keys(KIND_LABEL) as ReportKind[]).map((k) => ({ name: KIND_LABEL[k], value: k })),
    });
    for (const kind of kinds) {
      for (;;) {
        const src = (await input({ message: `${KIND_LABEL[kind]}: file or folder (PDF, Word, Markdown, text, HTML, SARIF, CSV) or link — blank when done` })).trim();
        if (!src) break;
        try {
          queue.push(...expandSource({ kind, source: src.replace(/^~(?=\/)/, process.env.HOME ?? "~") }));
        } catch (e) {
          log.warn((e as Error).message);
        }
      }
    }
  }
  if (queue.length === 0) return { reports: existing.reports, added: 0 };

  // Consent: unstructured reports are sent to the agent backend to extract findings.
  const needsAgent = queue.some(readsWithAgent);
  let agent: ((t: { system: string; prompt: string }) => Promise<{ text: string }>) | undefined;
  if (needsAgent) {
    const b = await getBackend();
    if (b) {
      const ok = interactive
        ? await confirm({
            message: `Send the text to ${b.name} to extract the findings and facts? (${b.name === "ollama" ? "stays on this machine" : b.name === "opencode" ? "leaves this machine unless your opencode model is local" : "leaves this machine"}; secrets in it are not copied into .levi/)`,
            default: true,
          })
        : true; // --report on the command line is the consent
      if (ok) {
        agent = (t) =>
          b.run({
            role: "threat-model",
            system: t.system,
            prompt: t.prompt,
            ctx: { root, cfg: state.config(), depPolicy: state.depPolicy(), workDir: state.workDir },
            stateRoot: root,
            label: "extract report findings",
          });
      }
    }
  }

  if (interactive) {
    cfg.reports.store = await select({
      message: "Where should the extracted findings be kept?",
      default: cfg.reports.store,
      choices: [
        { name: "Only on this machine: .levi/private/ (git-ignored) — recommended, unfixed findings are sensitive", value: "local" as const },
        { name: "In the repo: .levi/prior-reports.yaml (shared with everyone who can read the repo)", value: "repo" as const },
      ],
    });
    state.saveConfig(cfg);
  }

  const added = (await readSources(queue, existing, agent)).length;
  if (added) {
    const file = state.savePriorReports(existing, cfg.reports.store);
    log.ok(`saved ${path.relative(root, file)}`);
  }
  return { reports: existing.reports, added };
}
