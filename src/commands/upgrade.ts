import { type Reviewed, reviewedBy } from "../fix/reviewed.js";
import { code, prBody } from "../git/pr.js";
import { openDraftPr } from "../git/pull-request.js";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { field, tag } from "../agents/parse.js";
import { upgradePrompt, upgradeReviewPrompt, upgradeReviewSystem, upgradeSystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import type { BackendName, Config, EcosystemId } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { applyUpdate } from "../deps/apply.js";
import { fromPurl } from "../deps/ecosystems.js";
import type { Candidate } from "../deps/evidence.js";
import { detectUsages, fetchCycles, supportedTarget, type Usage } from "../detect/eol.js";
import { upgradeScopeViolations } from "../fix/scope.js";
import { changedFiles, commitAll, commitCount, createWorktree, discardChanges, exportPatches, removeWorktree, runStamp, workingDiff, type Worktree } from "../git/worktree.js";
import { rescanFiles } from "../scanners/run.js";
import type { ToolContext } from "../tools/registry.js";
import { agentBadge } from "../util/agent-ui.js";
import { log } from "../util/log.js";
import { agentFor, decide } from "./deps.js";
import { runSuite } from "../fix/run-tests.js";

/**
 * `levi upgrade <target>[@version]`: a major-version move of a runtime (Node.js, Python, Go, Ruby,
 * PHP, .NET) or a package, on its own branch. levi makes the version change itself, deterministic
 * and reviewable; a package version must first pass the supply-chain gate. When the tests then
 * fail, the upgrade agent repairs the code, held to the fix gates: scope, rescan, the whole test
 * suite, and a blind review on another backend.
 */

export const RUNTIMES: Record<string, { label: string; ciKey?: string; image?: string }> = {
  nodejs: { label: "Node.js", ciKey: "node-version", image: "node" },
  python: { label: "Python", ciKey: "python-version", image: "python" },
  go: { label: "Go", ciKey: "go-version", image: "golang" },
  ruby: { label: "Ruby", ciKey: "ruby-version", image: "ruby" },
  php: { label: "PHP", ciKey: "php-version", image: "php" },
  dotnet: { label: ".NET", ciKey: "dotnet-version" },
};

/** Frameworks endoflife.date tracks, and the package that carries their version. */
const FRAMEWORK_PACKAGES: Record<string, { ecosystem: EcosystemId; name: string }> = {
  angular: { ecosystem: "npm", name: "@angular/core" },
  vue: { ecosystem: "npm", name: "vue" },
  nextjs: { ecosystem: "npm", name: "next" },
  nuxt: { ecosystem: "npm", name: "nuxt" },
  electron: { ecosystem: "npm", name: "electron" },
  django: { ecosystem: "pypi", name: "django" },
  rails: { ecosystem: "rubygems", name: "rails" },
  laravel: { ecosystem: "packagist", name: "laravel/framework" },
  symfony: { ecosystem: "packagist", name: "symfony/framework-bundle" },
};

export type UpgradeTarget = { kind: "runtime"; product: string; label: string; to: string; usage?: Usage } | { kind: "package"; product?: string; candidate: Candidate };

/** The ecosystem of a bare package name, from the manifests at the root. */
export function guessEcosystem(root: string): EcosystemId | null {
  const has = (f: string) => existsSync(path.join(root, f));
  if (has("package.json")) return "npm";
  if (has("pyproject.toml") || has("requirements.txt") || has("Pipfile")) return "pypi";
  if (has("go.mod")) return "go";
  if (has("Cargo.toml")) return "cargo";
  if (has("Gemfile")) return "rubygems";
  if (has("composer.json")) return "packagist";
  if (has("pom.xml")) return "maven";
  if (readdirSync(root).some((f) => /\.(cs|fs|vb)proj$/.test(f))) return "nuget";
  return null;
}

/** Version the package is at now, from the manifest (best effort, for the gate's "from"). */
function currentVersion(root: string, c: { ecosystem: EcosystemId; name: string }): string | undefined {
  try {
    if (c.ecosystem === "npm") {
      const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as Record<string, Record<string, string> | undefined>;
      const spec = pkg.dependencies?.[c.name] ?? pkg.devDependencies?.[c.name];
      return spec ? /(\d+(?:\.\d+){0,2})/.exec(spec)?.[1] : undefined;
    }
  } catch {
    /* unreadable */
  }
  return undefined;
}

/** Resolve "nodejs@22", "next@15.1.0", "pkg:npm/next@15.1.0", "django" (to the newest supported line). */
export async function resolveTarget(root: string, spec: string, workDir: string): Promise<UpgradeTarget> {
  if (spec.startsWith("pkg:")) {
    const p = fromPurl(spec);
    return { kind: "package", candidate: { ...p, from: currentVersion(root, p), reason: "manual" } };
  }
  const at = spec.lastIndexOf("@");
  const name = (at > 0 ? spec.slice(0, at) : spec).trim();
  let version = at > 0 ? spec.slice(at + 1).trim() : "";
  const product = name.toLowerCase() === "node" ? "nodejs" : name.toLowerCase();
  const usage = detectUsages(root).find((u) => u.product === product);

  if (RUNTIMES[product] || FRAMEWORK_PACKAGES[product]) {
    if (FRAMEWORK_PACKAGES[product] && version && !/^\d+\.\d+\.\d+/.test(version)) {
      // A release line ("15") means its latest release.
      const c = (await fetchCycles(product, path.join(workDir, "eol")))?.find((x) => x.cycle === version);
      if (c?.latest) version = c.latest;
    }
    if (!version) {
      const cycles = await fetchCycles(product, path.join(workDir, "eol"));
      const t = cycles ? supportedTarget(cycles) : null;
      if (!t) throw new Error(`no supported ${product} release line found (offline?): give the version, e.g. levi upgrade ${product}@<version>`);
      version = RUNTIMES[product] ? t.cycle : (t.latest ?? t.cycle);
    }
    if (RUNTIMES[product]) return { kind: "runtime", product, label: RUNTIMES[product]!.label, to: version, usage };
    const pkg = FRAMEWORK_PACKAGES[product]!;
    if (!/^\d+\.\d+\.\d+/.test(version)) throw new Error(`give an exact ${pkg.name} version, e.g. levi upgrade ${product}@${version}.0.0`);
    return { kind: "package", product, candidate: { ...pkg, version, from: currentVersion(root, pkg) ?? usage?.version, reason: "manual" } };
  }
  if (!version) throw new Error(`give the version to upgrade ${name} to, e.g. levi upgrade ${name}@2.0.0`);
  const ecosystem = guessEcosystem(root);
  if (!ecosystem) throw new Error(`cannot tell which ecosystem ${name} belongs to: use a purl, e.g. pkg:npm/${name}@${version}`);
  return { kind: "package", candidate: { ecosystem, name, version, from: currentVersion(root, { ecosystem, name }), reason: "manual" } };
}

/** Rewrite every runtime version declaration levi knows how to find. Returns the files changed. */
export function bumpRuntime(root: string, product: string, to: string): string[] {
  const rt = RUNTIMES[product];
  if (!rt) return [];
  const changed: string[] = [];
  const major = to.split(".")[0]!;
  const edit = (file: string, fn: (t: string) => string) => {
    const abs = path.join(root, file);
    if (!existsSync(abs)) return;
    const before = readFileSync(abs, "utf8");
    const after = fn(before);
    if (after !== before) {
      writeFileSync(abs, after);
      changed.push(file);
    }
  };
  const verLine = (t: string) => t.replace(/^(\s*v?)\d[\w.]*/m, `$1${to}`);
  if (product === "nodejs") {
    edit(".nvmrc", verLine);
    edit(".node-version", verLine);
    edit("package.json", (t) => t.replace(/("engines"\s*:\s*\{[^}]*"node"\s*:\s*")[^"]*(")/, `$1>=${major}$2`));
  }
  if (product === "python") {
    edit(".python-version", verLine);
    edit("runtime.txt", (t) => t.replace(/python-\d[\w.]*/, `python-${to}`));
    edit("pyproject.toml", (t) => t.replace(/^(requires-python\s*=\s*["'])[^"']*(["'])/m, `$1>=${to}$2`));
  }
  if (product === "go") edit("go.mod", (t) => t.replace(/^go\s+\d[\w.]*/m, `go ${to}`));
  if (product === "ruby") edit(".ruby-version", (t) => t.replace(/^(\s*(?:ruby-)?)\d[\w.]*/m, `$1${to}`));
  if (product === "php") edit("composer.json", (t) => t.replace(/("php"\s*:\s*")[^"]*(")/, `$1>=${to}$2`));
  if (product === "dotnet") edit("global.json", (t) => t.replace(/("version"\s*:\s*")\d[^"]*(")/, `$1${to}.100$2`));
  const toolName = product === "nodejs" ? "nodejs" : product;
  edit(".tool-versions", (t) => t.replace(new RegExp(`^(${toolName}\\s+)\\S+`, "m"), `$1${to}`));
  // Base images keep their variant suffix: node:16-alpine -> node:22-alpine.
  if (rt.image) {
    const re = new RegExp(`^(FROM\\s+(?:\\S+/)?${rt.image}:)\\d[\\w.]*`, "gim");
    for (const f of readdirSync(root).filter((x) => /^Dockerfile/i.test(x))) edit(f, (t) => t.replace(re, `$1${to}`));
  }
  // CI: only the version keys (node-version: 16 -> 22), never anything else in a workflow.
  const wfDir = path.join(root, ".github", "workflows");
  if (rt.ciKey && existsSync(wfDir)) {
    const re = new RegExp(`^(\\s*${rt.ciKey}:\\s*['"]?)\\d[\\w.x]*(['"]?\\s*)$`, "gm");
    for (const f of readdirSync(wfDir).filter((x) => /\.ya?ml$/.test(x))) edit(path.join(".github", "workflows", f), (t) => t.replace(re, `$1${to}$2`));
  }
  return changed;
}

export interface UpgradeResult {
  what: string;
  outcome: "committed" | "blocked" | "failed" | "needs-work" | "unchanged";
  detail: string;
  commits: number;
  needs?: string;
  /** Set when an agent changed code for it. */
  reviewed?: Reviewed;
}

/** Upgrade inside an existing worktree (used by `levi upgrade` and `levi secure --apply`). */
export async function upgradeIn(
  state: ProjectState,
  wt: Worktree,
  target: UpgradeTarget,
  o: { backend?: BackendName; agent?: boolean; baselineTestsPass?: boolean | null } = {},
): Promise<UpgradeResult> {
  const cfg = state.config();
  const startCommits = await commitCount(wt.path, wt.base);
  const what = target.kind === "runtime" ? `${target.label} ${target.usage?.version ?? "?"} → ${target.to}` : `${target.candidate.name} ${target.candidate.from ?? "?"} → ${target.candidate.version}`;
  const result = (outcome: UpgradeResult["outcome"], detail: string, needs?: string, reviewed?: Reviewed) =>
    commitCount(wt.path, wt.base).then((n) => ({ what, outcome, detail, commits: n - startCommits, needs, reviewed }));
  const baseline = o.baselineTestsPass !== undefined ? o.baselineTestsPass : (await runSuite(wt.path, cfg, ["."])).ok;

  // 1. The version change, made by levi.
  if (target.kind === "package") {
    const policy = state.depPolicy();
    const agent = o.agent === false ? null : await agentFor(state.root, state, cfg, policy, o.backend);
    const d = await decide(target.candidate, policy, agent);
    if (d.final !== "allow") return result("blocked", `the supply-chain gate said ${d.final}: ${[...d.gate.reasons, ...d.gate.signals, d.note ?? ""].filter(Boolean).join("; ").slice(0, 300)}`);
    const dir = path.join(wt.path, target.candidate.dir ?? ".");
    const r = await applyUpdate(dir, target.candidate, state.depPolicy());
    if (!r.applied) {
      await discardChanges(wt.path);
      return result("failed", r.detail);
    }
  } else {
    const files = bumpRuntime(wt.path, target.product, target.to);
    if (!files.length) return result("unchanged", `no ${target.label} version declaration found to change`);
  }
  const bumpDiff = await workingDiff(wt.path);
  await commitAll(wt.path, `build: upgrade ${what}\n\nVersion change made by levi upgrade.`, cfg.output.commitDetails ? {} : null);

  // 2. Does it still work?
  const t = await runSuite(wt.path, cfg, [target.kind === "package" ? (target.candidate.dir ?? ".") : "."]);
  if (t.ok === null) return result("committed", `${t.why}: the version change is committed but nothing checked it. Build and test the branch before merging.`);
  if (t.ok) return result("committed", "tests pass with the new version");
  if (baseline === false) return result("needs-work", "tests failed before the upgrade too, so levi cannot tell what the upgrade broke");
  if (o.agent === false) return result("needs-work", "tests fail with the new version; the upgrade agent was not run (--no-agent)");

  // 3. The upgrade agent repairs the code, held to the fix gates.
  const a = await adaptCode(state, wt, what, bumpDiff, t.tail, { backend: o.backend, cfg });
  return result(a.ok ? "committed" : "needs-work", a.detail, a.needs, a.reviewed);
}

/**
 * The upgrade agent makes the code work with a version change that is already committed in `wt`.
 * Each attempt is held to the fix gates: scope, rescan, the whole test suite, and a blind review on
 * another backend. Commits when all hold; otherwise the worktree is left as it was.
 */
export async function adaptCode(
  state: ProjectState,
  wt: Worktree,
  what: string,
  bumpDiff: string,
  failure: string,
  o: { backend?: BackendName; cfg: Config },
): Promise<{ ok: boolean; detail: string; needs?: string; reviewed?: Reviewed }> {
  const cfg = o.cfg;
  const no = (detail: string, needs?: string) => ({ ok: false, detail, needs });
  const yes = (detail: string, needs: string | undefined, reviewed: Reviewed) => ({ ok: true, detail, needs, reviewed });
  const backend = await backendFor("upgrade", cfg, { override: o.backend });
  const reviewer = await backendFor("review", cfg, { override: o.backend, avoid: [backend.name] });
  const ctx: ToolContext = { root: wt.path, cfg, depPolicy: state.depPolicy(), workDir: state.workDir };
  log.step(`tests fail on the new version: ${agentBadge(backend.name)} adapts the code`);
  let feedback: string | undefined;
  let needs: string | undefined;
  for (let attempt = 0; attempt <= cfg.fix.retries; attempt++) {
    let text: string;
    let wrote = backend.name;
    let by: BackendName | undefined;
    try {
      ({ text, backend: wrote } = await backend.run({
        role: "upgrade",
        system: upgradeSystem(backend.name !== "cursor"),
        prompt: upgradePrompt(what, bumpDiff.slice(0, 8000), failure, feedback),
        ctx,
        stateRoot: state.root,
        label: `upgrade ${what} attempt ${attempt + 1}`,
      }));
    } catch (e) {
      await discardChanges(wt.path);
      return no(`upgrade agent failed: ${(e as Error).message}`);
    }
    needs = tag(text, "needs");
    if (needs && /^none\.?$/i.test(needs.trim())) needs = undefined;
    const files = await changedFiles(wt.path);
    if ((tag(text, "status") ?? "").toLowerCase().startsWith("not_fixable") || files.length === 0) {
      await discardChanges(wt.path);
      return no(`the agent could not adapt the code: ${tag(text, "summary") ?? "no changes"}`, needs);
    }
    const forbidden = upgradeScopeViolations(files);
    if (forbidden.length) {
      feedback = `You changed files an upgrade may not touch (${forbidden.join(", ")}). Change code and its configuration only; name other needed package changes in <needs>.`;
      await discardChanges(wt.path);
      continue;
    }
    const { findings } = await rescanFiles(wt.path, cfg, state.workDir, files);
    const serious = findings.filter((x) => severityRank(x.severity) >= severityRank("high"));
    if (serious.length) {
      feedback = `Your change is flagged by the scanners: ${serious.map((x) => `${x.ruleId} at ${x.file}:${x.line}`).join("; ")}.`;
      await discardChanges(wt.path);
      continue;
    }
    const after = await runSuite(wt.path, cfg);
    if (after.ok === null) {
      await discardChanges(wt.path);
      return no(`the tests could not run: ${after.why}`);
    }
    if (!after.ok) {
      feedback = "The test suite still fails with your change.";
      failure = after.tail;
      await discardChanges(wt.path);
      continue;
    }
    if (cfg.fix.review) {
      let verdict = "";
      by = reviewer.name;
      let reason = "";
      try {
        const rv = await reviewer.run({
          role: "review",
          system: upgradeReviewSystem(),
          prompt: upgradeReviewPrompt(what, await workingDiff(wt.path)),
          ctx,
          stateRoot: state.root,
          label: `review upgrade ${what}`,
        });
        by = rv.backend; // another one than asked for, when that one failed
        verdict = (field(rv.text, "REVIEW") ?? "").toUpperCase();
        reason = field(rv.text, "REASON") ?? "";
      } catch (e) {
        reason = `review failed: ${(e as Error).message}`;
      }
      if (!verdict.startsWith("ACCEPT")) {
        feedback = `A reviewer rejected the change: ${reason || "no reason given"}`;
        await discardChanges(wt.path);
        continue;
      }
    }
    await commitAll(
      wt.path,
      `fix: adapt code to ${what}\n\n${tag(text, "summary") ?? ""}${needs ? `\n\nStill needed: ${needs}` : ""}`,
      cfg.output.commitDetails ? { agent: wrote, reviewer: by } : null,
    );
    const reviewed = reviewedBy(cfg, wrote, by);
    return yes(
      `tests pass after the agent adapted the code (${wrote}${reviewed === "none" ? ", not reviewed" : reviewed === "same" ? `, reviewed by ${by}: the same model, so not an independent second opinion` : `, reviewed by ${by}`})`,
      needs,
      reviewed,
    );
  }
  return no(`the version change is committed, but the code could not be adapted: ${feedback ?? "gave up"}`, needs);
}

export async function upgrade(root: string, spec: string, opts: { backend?: BackendName; agent?: boolean; pr?: boolean }): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first");
  const cfg = state.config();
  const target = await resolveTarget(root, spec, state.workDir);
  const label = target.kind === "runtime" ? `${target.product}-${target.to}` : `${target.candidate.name}-${target.candidate.version}`;
  const stamp = runStamp();
  const wt = await createWorktree(root, state.workDir, `${cfg.output.branchPrefix}upgrade-${label.replace(/[^\w.-]+/g, "_")}-${stamp}`, cfg.fix.worktreeDir);
  log.step(`upgrading on branch ${wt.branch}`);
  const r = await upgradeIn(state, wt, target, opts);
  const mark = r.outcome === "committed" ? "✓" : "✗";
  log.info(`  ${mark} ${r.outcome} ${r.what}: ${r.detail}`);
  if (r.needs) log.warn(`still needed: ${r.needs}`);

  const lines = [`# levi upgrade: ${r.what}`, "", `- Outcome: **${r.outcome}**: ${r.detail}`, `- Branch: \`${wt.branch}\` (${r.commits} commit(s)). Nothing was merged.`];
  if (r.needs) lines.push(`- Still needed: ${r.needs}`);
  if (r.commits > 0 && cfg.output.patches) {
    const files = await exportPatches(wt.path, wt.base, path.join(state.reportsDir, `patches-upgrade-${stamp}`));
    lines.push(`- Patches: ${files.map((f) => `\`${path.relative(root, f)}\``).join(", ")}`);
  }
  const report = `${lines.join("\n")}\n`;
  if (r.commits > 0 && r.outcome === "committed" && (opts.pr ?? cfg.output.draftPr)) {
    try {
      log.ok(
        `draft PR: ${await openDraftPr(wt.path, { branch: wt.branch, title: `levi: upgrade ${r.what}`, since: wt.base, body: await prBody(wt.path, wt.base, wt.branch, [`Result: ${r.detail}`, ...(r.needs ? [`Still needed: ${code(r.needs, 500)}`] : [])]) })}`,
      );
    } catch (e) {
      log.warn(`draft PR not opened: ${(e as Error).message}`);
    }
  }
  const reportPath = state.writeReport(`upgrade-${stamp}.md`, report);
  await removeWorktree(root, wt, r.commits === 0);
  log.ok(`report: ${reportPath}`);
  if (r.commits > 0) log.ok(`review with: git log -p ${wt.base.slice(0, 10)}..${wt.branch}`);
  return r.outcome === "committed" ? 0 : 1;
}
