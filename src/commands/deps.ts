import type { Backend } from "../agents/backend.js";
import { prBody } from "../git/pr.js";
import { openDraftPr } from "../git/pull-request.js";
import { backendFor, candidates as backendsAvailable } from "../agents/router.js";
import { canRead, type PackageReading, readPackage } from "../deps/malware.js";
import { extractJson } from "../agents/parse.js";
import { depsPrompt, depsSystem } from "../agents/prompts.js";
import type { BackendName, Config, DepPolicy, EcosystemId } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { type ApplyResult, applyUpdate } from "../deps/apply.js";
import { supportedVersion } from "../deps/add.js";
import { outdatedCandidates, vulnerableCandidates } from "../deps/candidates.js";
import { fromPurl, pkgKey } from "../deps/ecosystems.js";
import { NOT_PUBLIC } from "../deps/sources.js";
import { type Candidate, collectDeepEvidence, collectEvidence, type Evidence } from "../deps/evidence.js";
import { evaluate, type GateDecision, type Verdict } from "../deps/gate.js";
import { listedKey, purlType } from "../deps/sbom.js";
import { lockDiff, readLockfiles, readLockfilesChecked } from "../deps/lockfile.js";
import { inClone } from "../git/clones.js";
import { lockKind } from "../deps/lock-sources.js";
import { changedFiles, commitAll, commitCount, createWorktree, discardChanges, exportPatches, removeWorktree, runStamp, type Worktree } from "../git/worktree.js";
import { rescanDependencies } from "../scanners/run.js";
import type { ToolContext } from "../tools/registry.js";
import { run } from "../util/exec.js";
import { agentBadge } from "../util/agent-ui.js";
import { bold, dim, green, log, plain, red, yellow } from "../util/log.js";
import { mapLimit } from "../util/pool.js";
import path from "node:path";

export interface DepsOptions {
  outdated: boolean;
  latest: boolean;
  apply: boolean;
  test: boolean;
  backend?: BackendName;
  pr?: boolean;
  json?: boolean;
}

export interface DepDecision {
  candidate: Candidate;
  gate: GateDecision;
  agent?: { verdict: Verdict; confidence?: number; reasons: string[]; suspicious: string[]; backend: string };
  /** What the malware agent said after reading the package. */
  reading?: PackageReading;
  final: Verdict;
  applied?: string;
  note?: string;
}

const key = (p: { ecosystem: EcosystemId; name: string }) => listedKey({ type: purlType(p.ecosystem), name: p.name });
export const DEP_FILE = /^(package\.json|pnpm-workspace\.yaml|pyproject\.toml|go\.(mod|sum)|Cargo\.toml|Gemfile|composer\.json|pom\.xml|.+\.(cs|fs|vb)proj)$/;
const bare = (v: string) => v.replace(/^v/, "");
const paint = (v: Verdict) => (v === "allow" ? green(v) : v === "block" ? red(v) : yellow(v));

export interface DepsAgent {
  backend: Backend;
  ctx: ToolContext;
  stateRoot: string;
  /** Answers so far, for a run that builds its branch more than once. */
  answers?: Map<string, DepDecision>;
  /** Read packages before they are adopted; the second is asked when the first finds nothing. */
  readers?: Backend[];
  /** Added to the task, by levi itself. */
  note?: string;
}

/** Gate one candidate, asking the dependency agent only about `review` cases. */
export async function decide(c: Candidate, policy: DepPolicy, agent: DepsAgent | null): Promise<DepDecision> {
  let ev: Evidence = await collectEvidence(c, policy);
  let gate = evaluate(c, ev, policy);
  if (gate.verdict === "allow" || gate.verdict === "review") {
    ev = { ...ev, ...(await collectDeepEvidence(c, policy)) };
    gate = evaluate(c, ev, policy);
  }
  const reading = await maybeRead(c, gate, ev, policy, agent);
  if (reading && reading.verdict !== "clean") {
    // Stricter only: this comes after the gate, so a block has already been returned as one.
    const final: Verdict = reading.verdict === "malicious" ? "block" : "hold";
    return {
      candidate: c,
      gate,
      reading,
      final,
      note: reading.verdict === "failed" ? "its files could not be read: list it under `trusted` in .levi/dep-policy.yaml if you have checked it yourself" : undefined,
    };
  }
  const read = reading ? { reading } : {};
  if (gate.verdict !== "review") return { candidate: c, gate, ...read, final: gate.verdict };

  if (!agent) return { candidate: c, gate, final: "hold", note: "needs review, but no agent backend is available" };
  const id = `${key(c)}@${c.version}<${c.from ?? ""}`;
  const known = agent.answers?.get(id);
  if (known) return { ...known, candidate: c };
  try {
    const res = await agent.backend.run({
      role: "deps",
      system: depsSystem(),
      prompt:
        depsPrompt({ candidate: c, signals: gate.signals, needsHuman: gate.needsHuman, evidence: ev }) +
        (reading ? `\n\nAnother agent read the files of this version and found nothing harmful. That is not proof.` : "") +
        (agent.note ? `\n\n${agent.note}` : ""),
      ctx: agent.ctx,
      stateRoot: agent.stateRoot,
      label: `${c.ecosystem}:${c.name} ${c.from ?? "∅"} → ${c.version}`,
    });
    const j = extractJson(res.text) as { verdict?: string; confidence?: number; reasons?: string[]; suspicious?: string[] };
    const v: Verdict = j.verdict === "allow" || j.verdict === "block" || j.verdict === "hold" ? j.verdict : "hold";
    const agentOut = { verdict: v, confidence: j.confidence, reasons: j.reasons ?? [], suspicious: j.suspicious ?? [], backend: res.backend };
    // A person decides anything that needed a human, whatever the agent says.
    const final: Verdict = gate.needsHuman ? "hold" : v;
    const answer: DepDecision = { candidate: c, gate, ...read, agent: agentOut, final, note: gate.needsHuman ? `needs your decision (agent recommends ${v})` : undefined };
    agent.answers?.set(id, answer);
    return answer;
  } catch (e) {
    return { candidate: c, gate, ...read, final: "hold", note: `agent review failed: ${(e as Error).message}` };
  }
}

/** Reads the package when the policy asks for it. Undefined: not read, and the gate stands on its own. */
async function maybeRead(c: Candidate, gate: GateDecision, ev: Evidence, policy: DepPolicy, agent: DepsAgent | null): Promise<PackageReading | undefined> {
  if (!agent?.readers?.length || policy.readPackages === "off" || gate.verdict === "hold" || gate.verdict === "block") return undefined;
  if (!canRead(c) || policy.trusted.includes(pkgKey(c))) return undefined;
  // Not on the public registry: perhaps private, so nothing about it is downloaded or sent.
  if (!ev.registry.ok && ev.registry.error === NOT_PUBLIC) return undefined;
  const added = !c.from && (c.direct || c.reason === "manual");
  if (gate.verdict !== "review" && !(added && policy.readPackages === "new")) return undefined;
  return readPackage(c, agent.readers, agent.ctx, agent.stateRoot);
}

export function printDecision(d: DepDecision): void {
  const c = d.candidate;
  const head = `${paint(d.final).padEnd(15)} ${c.ecosystem}:${c.name} ${c.from ?? "∅"} → ${c.version || "(no fix)"} ${dim(`[${c.reason}]`)}`;
  log.info(head);
  for (const r of d.gate.reasons) log.info(dim(`      gate: ${r}`));
  for (const s of d.gate.signals) log.info(dim(`      signal: ${s}`));
  for (const n of d.gate.notes ?? []) log.info(dim(`      note: ${n}`));
  if (d.reading) {
    log.info(dim("      files read by ") + d.reading.by.map(agentBadge).join(dim(" and ")) + dim(`: ${d.reading.verdict}${d.reading.summary ? ` — ${plain(d.reading.summary, 200)}` : ""}`));
    for (const f of d.reading.findings.slice(0, 5)) log.info(dim(`        ${plain(f.file, 120)}${f.line ? `:${f.line}` : ""}  ${plain(f.what, 200)}`));
    if (d.reading.missed && d.reading.by.length) log.info(dim(`        no second opinion: ${plain(d.reading.missed, 200)}`));
    if (d.reading.unread.length)
      log.info(
        dim(
          `        not readable as text: ${d.reading.unread
            .slice(0, 3)
            .map((x) => plain(x, 80))
            .join(", ")}${d.reading.unread.length > 3 ? ` and ${d.reading.unread.length - 3} more` : ""}`,
        ),
      );
  }
  if (d.agent) log.info(dim(`      agent (`) + agentBadge(d.agent.backend) + dim(`): ${d.agent.verdict} — ${d.agent.reasons.join("; ").slice(0, 200)}`));
  if (d.note) log.info(dim(`      note: ${d.note}`));
}

/** `levi deps check pkg:npm/foo@1.2.3 ...` — gate arbitrary package versions. */
export async function depsCheck(root: string, purls: string[], opts: { backend?: BackendName; agent: boolean; json?: boolean }): Promise<number> {
  const state = new ProjectState(root);
  const cfg = state.config(); // without a project: your own settings
  const policy = state.exists() ? state.depPolicy() : (await import("../config/schema.js")).DepPolicy.parse({});
  state.ensure();
  const agent = opts.agent ? await agentFor(root, state, cfg, policy, opts.backend) : null;
  const decisions = await mapLimit(purls, 4, async (p) => {
    const ref = fromPurl(p);
    return decide({ ...ref, reason: "manual" }, policy, agent);
  });
  if (opts.json) console.log(JSON.stringify(decisions, null, 2));
  else decisions.forEach(printDecision);
  return decisions.some((d) => d.final === "block") ? 3 : decisions.some((d) => d.final !== "allow") ? 2 : 0;
}

export async function agentFor(root: string, state: ProjectState, cfg: Config, policy: DepPolicy, override?: BackendName): Promise<DepsAgent | null> {
  try {
    const backend = await backendFor("deps", cfg, { override });
    const names = override ? [override] : (await backendsAvailable("malware", cfg)).slice(0, cfg.agents.spreadVotes ? 2 : 1);
    const readers = policy.readPackages === "off" ? [] : await Promise.all(names.map((n) => backendFor("malware", cfg, { override: n })));
    return { backend, readers, ctx: { root, cfg, depPolicy: policy, workDir: state.workDir }, stateRoot: root };
  } catch (e) {
    log.warn(`no agent for review cases (${(e as Error).message.split("\n")[0]}); they will be held`);
    return null;
  }
}

/**
 * Steps 1-2 of `deps`, also used by `secure`: find candidate updates and run
 * each through the supply-chain gate (agent review only for unclear cases).
 * Changes nothing.
 */
export async function gateDependencies(
  root: string,
  opts: { outdated?: boolean; latest?: boolean; backend?: BackendName },
): Promise<{ decisions: DepDecision[]; manual: Candidate[]; agent: Awaited<ReturnType<typeof agentFor>> }> {
  const state = new ProjectState(root);
  const cfg = state.config();
  const policy = state.depPolicy();
  const project = state.project();

  // 1. Candidates
  log.step("finding vulnerable dependencies (osv-scanner)");
  const vulns = await rescanDependencies(root, cfg);
  let candidates = await mapLimit(vulnerableCandidates(vulns), 4, async (c) => {
    const version = c.version ? await supportedVersion(c.ecosystem, c.name, c.version) : c.version;
    if (version !== c.version) log.info(`  ${c.name} ${c.version} is deprecated: looking at ${version} instead`);
    return { ...c, version };
  });
  if (opts.outdated) {
    log.step(`finding outdated dependencies (${opts.latest ? "latest" : "within declared ranges"})`);
    const seen = new Set(candidates.filter((c) => (c.dir ?? ".") === ".").map((c) => `${c.ecosystem}:${c.name}`));
    candidates.push(...(await outdatedCandidates(root, project, !!opts.latest)).filter((c) => !seen.has(`${c.ecosystem}:${c.name}`)));
  }
  const manual = candidates.filter((c) => !c.version);
  candidates = candidates.filter((c) => c.version);
  for (const m of manual) log.warn(`${m.ecosystem}:${m.name}@${m.from} is flagged malicious and has no fixed version: remove it by hand`);
  if (candidates.length === 0) {
    log.ok("no dependency updates to consider");
    return { decisions: [], manual, agent: null };
  }

  // 2. Gate (+ agent review for unclear cases)
  log.step(`gating ${candidates.length} candidate update(s): Socket, OSV, GitHub advisories, deps.dev, registry, cooldown ${policy.cooldownDays}d`);
  const agent = await agentFor(root, state, cfg, policy, opts.backend);
  const decisions = await mapLimit(candidates, 4, (c) => decide(c, policy, agent));
  decisions.forEach(printDecision);
  return { decisions, manual, agent };
}

export async function deps(root: string, opts: DepsOptions): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first");
  const cfg = state.config();
  const policy = state.depPolicy();

  const { decisions, manual, agent } = await gateDependencies(root, opts);
  if (decisions.length === 0) return manual.length ? 3 : 0;

  // 3. Apply allowed updates in a worktree, gating every transitive change too
  const stamp = runStamp();
  const extra: string[] = [];
  let tests = "**Tests were not run**: wait for CI before merging.";
  const allowed = decisions.filter((d) => d.final === "allow");
  if (opts.apply && allowed.length) {
    const wt = await createWorktree(root, state.workDir, `${cfg.output.branchPrefix}deps-${stamp}`, cfg.fix.worktreeDir);
    log.step(`applying ${allowed.length} update(s) on branch ${wt.branch} (install scripts disabled)`);
    await applyDecisions(wt, allowed, policy, agent, cfg.output.commitDetails);

    const committed = await commitCount(wt.path, wt.base);
    if (committed > 0) {
      const remaining = await rescanDependencies(wt.path, cfg);
      extra.push(`- Branch \`${wt.branch}\`: ${committed} update(s). Vulnerable packages remaining after updates: ${remaining.length}.`);
      if (opts.test && cfg.fix.testCommand?.length) {
        const [bin, ...args] = cfg.fix.testCommand;
        const t = await run(bin!, args, { cwd: wt.path, timeoutMs: 30 * 60_000 });
        tests = t.exitCode === 0 ? "Tests pass." : `**Tests fail** (exit ${t.exitCode}).`;
        extra.push(`- Tests after updates: ${t.exitCode === 0 ? "pass" : `**fail** (exit ${t.exitCode})`}. Install dependencies with scripts disabled before running them where possible.`);
      } else {
        extra.push("- Lockfiles were updated without installing anything; run your tests (or CI) on the branch before merging.");
      }
      if (cfg.output.patches) {
        const files = await exportPatches(wt.path, wt.base, path.join(state.reportsDir, `patches-${stamp}`));
        extra.push(`- Patches: ${files.map((f) => `\`${path.relative(root, f)}\``).join(", ")}`);
      }
      if (opts.pr ?? cfg.output.draftPr) {
        try {
          extra.push(
            `- Draft PR: ${await openDraftPr(wt.path, { branch: wt.branch, title: `levi: dependency updates (${committed})`, since: wt.base, body: await prBody(wt.path, wt.base, wt.branch, [`Every update passed the supply-chain gate, with the packages it pulls in. Vulnerable packages remaining: ${remaining.length}.`, tests]) })}`,
          );
        } catch (e) {
          log.warn(`draft PR not opened: ${(e as Error).message}`);
        }
      }
    }
    await removeWorktree(root, wt, committed === 0);
  } else if (!opts.apply) {
    extra.push("- Dry run: nothing applied.");
  }

  const reportPath = state.writeReport(`deps-${stamp}.md`, depsReport(decisions, extra, manual));
  log.ok(`report: ${reportPath}`);
  if (opts.json) console.log(JSON.stringify(decisions, null, 2));
  const counts = (v: Verdict) => decisions.filter((d) => d.final === v).length;
  log.info(bold(`\nallow ${counts("allow")} · hold ${counts("hold")} · block ${counts("block")}`));
  return counts("block") || manual.length ? 3 : counts("hold") ? 2 : 0;
}

/**
 * Apply allowed updates as one commit each in `wt`, gating every transitive change they pull in.
 * An update that cannot be applied or verified is reverted and its decision set to hold or block.
 * Used by `levi deps`, `levi deps install` (which passes its own `apply`) and `levi secure --apply`.
 */
export async function applyDecisions(
  wt: Worktree,
  allowed: DepDecision[],
  policy: DepPolicy,
  agent: Awaited<ReturnType<typeof agentFor>>,
  commitDetails = true,
  apply: (cwd: string, c: Candidate, policy: DepPolicy) => Promise<ApplyResult> = applyUpdate,
): Promise<void> {
  for (const d of allowed) {
    const dir = path.join(wt.path, d.candidate.dir ?? ".");
    const before = readLockfiles(dir);
    const res = await apply(dir, d.candidate, policy);
    if (!res.applied) {
      d.final = "hold";
      d.note = res.detail;
      await discardChanges(wt.path);
      log.warn(`  ${d.candidate.name}: ${res.detail}`);
      continue;
    }
    // Package managers run some of a project's own code (.pnpmfile.cjs). In a repository levi cloned
    // that code may not add anything of its own to the commit.
    const odd = inClone(wt.path) ? (await changedFiles(wt.path)).filter((f) => !DEP_FILE.test(path.posix.basename(f)) && lockKind(f) === null) : [];
    if (odd.length) {
      d.final = "hold";
      d.note = `the update also changed other files, so it was not used: ${odd.slice(0, 5).join(", ")}`;
      await discardChanges(wt.path);
      log.warn(`  ${d.candidate.name}: ${d.note}`);
      continue;
    }
    // Fail closed: if the updated lockfile cannot be read, its transitive changes cannot be gated.
    const afterRead = readLockfilesChecked(dir);
    if (afterRead.errors.length) {
      d.final = "hold";
      d.note = `cannot verify transitive changes: could not parse ${afterRead.errors.map((e) => `${e.file} (${e.error})`).join(", ")} after the update`;
      await discardChanges(wt.path);
      log.warn(`  ${d.candidate.name}: ${d.note}`);
      continue;
    }
    const diff = lockDiff(before, afterRead.packages);
    // The tool may pick another version than the one that passed the gate: then that one is gated
    // below like any other change, and named from here on.
    const gated = bare(d.candidate.version);
    const got = [...diff.changed, ...diff.added].filter((p) => key(p) === key(d.candidate)).map((p) => bare(p.version));
    if (got.length && !got.includes(gated)) d.candidate = { ...d.candidate, version: got[0]! };
    const transitive: Candidate[] = [
      ...diff.added.map((p) => ({ ...p, reason: "transitive" as const })),
      ...diff.changed.map((p) => ({ ...p, from: p.from.split(",")[0], reason: "transitive" as const })),
    ].filter((p) => !(key(p) === key(d.candidate) && bare(p.version) === gated));
    const tDecisions = await mapLimit(transitive, 4, (t) => decide(t, policy, agent));
    const bad = tDecisions.filter((t) => t.final !== "allow");
    if (bad.length) {
      d.final = bad.some((t) => t.final === "block") ? "block" : "hold";
      d.note = `pulls in transitive changes that did not pass the gate: ${bad.map((t) => `${t.candidate.name}@${t.candidate.version} (${t.final}: ${[...t.gate.reasons, ...t.gate.signals].join("; ").slice(0, 120)})`).join(", ")}`;
      await discardChanges(wt.path);
      log.warn(`  ${d.candidate.name}: ${d.note}`);
      continue;
    }
    if (!(await changedFiles(wt.path)).length) {
      log.ok(`  ${d.candidate.name} ${d.candidate.version} is already in the lockfile`);
      continue;
    }
    const commit = await commitAll(
      wt.path,
      `deps: bump ${d.candidate.name} from ${d.candidate.from ?? "∅"} to ${d.candidate.version}\n\nReason: ${d.candidate.reason}\nGate: ${d.gate.reasons.join("; ")}${d.agent ? `\nAgent review: ${d.agent.reasons.join("; ")}` : ""}\nTransitive packages checked: ${transitive.length}`,
      commitDetails ? { reviewer: d.agent?.backend } : null,
    );
    d.applied = commit;
    log.ok(`  ${d.candidate.name} ${d.candidate.from ?? ""} → ${d.candidate.version} (${commit}, ${transitive.length} transitive checked)`);
  }
}

function depsReport(decisions: DepDecision[], extra: string[], manual: Candidate[] = []): string {
  const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
  const out = ["# levi deps", "", `_Generated ${new Date().toISOString()}_`, "", ...extra, ""];
  if (manual.length) {
    out.push("## Remove by hand", "", ...manual.map((m) => `- **${m.ecosystem}:${m.name}@${m.from}** is flagged malicious and has no fixed version.`), "");
  }
  out.push("## Decisions", "", "| verdict | package | from → to | reason | evidence | agent | applied |", "|---|---|---|---|---|---|---|");
  for (const d of decisions) {
    const c = d.candidate;
    const evidence = esc([...d.gate.reasons, ...d.gate.signals, d.note ?? "", ...(d.gate.notes ?? [])].filter(Boolean).join("; ")).slice(0, 300);
    const agent = d.agent ? esc(`${d.agent.verdict}: ${d.agent.reasons.join("; ")}`).slice(0, 200) : "—";
    out.push(`| ${d.final} | \`${c.ecosystem}:${c.name}\` | ${c.from ?? "∅"} → ${c.version} | ${c.reason}${c.fixesSevere ? " (severe)" : ""} | ${evidence || "—"} | ${agent} | ${d.applied ?? "—"} |`);
  }
  out.push("");
  return out.join("\n");
}
