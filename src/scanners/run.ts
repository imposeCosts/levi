import { runCryptogrep } from "./cryptogrep.js";
import { runGhSecure } from "./gh-secure.js";
import { runGithubControls } from "./github.js";
import { runGitlabControls } from "./gitlab.js";
import { markUsage } from "../deps/usage.js";
import { runTrivyImage } from "./image.js";
import { runReleases } from "./releases.js";
import { runSecretHistory } from "./secret-history.js";
import { markKnownExploited } from "../knowledge/kev.js";
import { runEol } from "../detect/eol.js";
import { statSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { isLocked, readActionsLock } from "../detect/actions-lock.js";
import { readApprovals, unapproved } from "../detect/approvals.js";
import { scanAgentTooling } from "../detect/agent-tooling.js";
import { scanModelFiles } from "../detect/model-files.js";
import { scanAppChecks } from "../detect/app-checks.js";
import { analyzeCi } from "../detect/cicd.js";
import { copyVisibleTree, ignoredPaths, isGitRepo, unignoredDependencyDirs, untrackedDependencies } from "../util/gitignore.js";
import { Config, type Finding } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { relPath, writeFileNoFollow } from "../util/paths.js";
import { run, versionOf, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { dedupe, parseOsvScannerJson, parseSarif } from "./normalize.js";
import { phpFileOf, writePhpScripts } from "./php-scripts.js";
import { ruleSources, type RuleSource } from "./rules.js";

export interface ScanOutcome {
  findings: Finding[];
  ran: string[];
  /** Finding `tool` values whose scanner ran successfully (for marking absent findings fixed). */
  completeTools: string[];
  /** Rule packs that are not installed here: their earlier findings were not looked for. */
  missingPacks: string[];
  skipped: Array<{ scanner: string; reason: string }>;
}

function tmpDir(workDir: string): string {
  return mkdtempSync(path.join(workDir, "scan-"));
}

function readJson(file: string): unknown {
  if (!existsSync(file)) return null;
  const text = readFileSync(file, "utf8").trim();
  return text ? JSON.parse(text) : null;
}

export async function sastBinary(cfg: Config): Promise<"opengrep" | "semgrep" | null> {
  const pref = cfg.scanners.sast;
  if (pref === "off") return null;
  if (pref === "opengrep" || pref === "auto") if (await which("opengrep")) return "opengrep";
  if (pref === "semgrep" || pref === "auto") if (await which("semgrep")) return "semgrep";
  return null;
}

interface SastResult {
  findings: Finding[];
  note?: string;
  /** Rule packs that failed (invalid for this scanner version, unreachable registry, ...). */
  failedConfigs: string[];
  missingPacks?: string[];
}

/** One run per rule pack, so a pack this scanner version cannot parse doesn't silently zero out the others. */
async function runSast(root: string, cfg: Config, workDir: string, out: string, targets: string[], full = false): Promise<SastResult> {
  const bin = await sastBinary(cfg);
  if (!bin) return { findings: [], note: "no opengrep/semgrep on PATH", failedConfigs: [] };
  const snap = bin === "semgrep" && !!(await which("semgrep"))?.startsWith("/snap/");
  const { sources: found, missing: missingPacks } = await ruleSources(bin, cfg.scanners.rules, { project: workDir, refresh: full, snap });
  if (found.length === 0) return { findings: [], note: `${bin}: no usable rules configured`, failedConfigs: [], missingPacks };

  // Both find the .gitignore files of the repository they run in, not those of repositories further
  // down: a folder that is no repository is scanned as a copy without ignored files.
  const dir = full && cfg.scanners.respectGitignore && !isGitRepo(root) ? visibleTree(root, out) : root;
  const elsewhere = found.map((s) => ({ ...s, configs: s.configs.map((r) => (existsSync(path.resolve(root, r)) ? path.resolve(root, r) : r)) }));
  const runs = (dir === root ? found : elsewhere).map((s) => runSastConfig(bin, s, dir, cfg, targets));
  const scripts = path.join(out, "scripts");
  if (writePhpScripts(root, scripts, cfg.scanners.exclude, full ? undefined : targets)) runs.push(...elsewhere.map((s) => runSastConfig(bin, s, scripts, cfg, ["."], root)));
  const results = await Promise.all(runs);
  const findings = results.flatMap((r) => r.findings);
  const failed = results.filter((r) => r.error);
  const note = failed.length ? failed.map((r) => `${r.rule}: ${r.error}`).join("; ") : undefined;
  return { findings, note, failedConfigs: [...new Set(failed.map((r) => r.rule))], missingPacks };
}

/** `phpRoot`: the project, when `root` holds the scripts from its PHP files. */
async function runSastConfig(
  bin: "opengrep" | "semgrep",
  source: RuleSource,
  root: string,
  cfg: Config,
  targets: string[],
  phpRoot?: string,
): Promise<{ rule: string; findings: Finding[]; error?: string }> {
  const rule = source.name;
  if (source.error) return { rule, findings: [], error: source.error };
  // SARIF goes to stdout: sandboxed (e.g. snap) scanners may not be allowed to write into .levi/.work.
  const args = ["scan", "--sarif", "--quiet", "--disable-version-check", ...source.configs.flatMap((c) => ["--config", c])];
  if (bin === "semgrep") args.push("--metrics=off");
  // The scripts are in .levi/, which git ignores and levi excludes: they are a project of their own.
  if (phpRoot) args.push("--no-git-ignore", "--project-root", ".");
  // Both read .gitignore themselves; dependency directories missing from it are excluded by name.
  const forgotten = cfg.scanners.respectGitignore ? unignoredDependencyDirs(root).map((d) => path.posix.basename(d)) : [];
  for (const e of new Set([...cfg.scanners.exclude, ...forgotten])) args.push("--exclude", e);
  args.push(...targets);
  const r = await run(bin, args, { cwd: root, timeoutMs: 30 * 60_000 });
  const start = r.stdout.indexOf("{");
  let sarif: { runs?: Array<{ invocations?: Array<{ executionSuccessful?: boolean; toolExecutionNotifications?: Array<{ level?: string; message?: { text?: string } }> }> }> } | null = null;
  try {
    sarif = start >= 0 ? JSON.parse(r.stdout.slice(start)) : null;
  } catch {
    sarif = null;
  }
  if (!sarif) return { rule, findings: [], error: `no SARIF (exit ${r.exitCode}): ${lastLine(r.stderr)}` };
  if (phpRoot) toPhpFiles(sarif as never, root);
  const findings = parseSarif(sarif as never, phpRoot ?? root, bin).map((f) => ({ ...f, rulePack: rule }));
  // Exit codes above 1 mean the scan itself had errors (bad config, parse failures of the rule pack).
  const inv = sarif.runs?.[0]?.invocations?.[0];
  const configError = r.exitCode > 1 || inv?.executionSuccessful === false;
  if (configError && findings.length === 0) {
    const msg = inv?.toolExecutionNotifications?.find((n) => n.level === "error")?.message?.text ?? lastLine(r.stderr);
    return { rule, findings, error: `exit ${r.exitCode}: ${msg.slice(0, 300)}` };
  }
  return { rule, findings };
}

/** Findings in a script belong to the PHP file that it is from: also their fingerprint, which has the file in it. */
function toPhpFiles(sarif: { runs?: Array<{ results?: Array<{ locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string } } }> }> }> }, scripts: string): void {
  for (const res of sarif.runs?.flatMap((r) => r.results ?? []) ?? [])
    for (const l of res.locations ?? []) {
      const at = l.physicalLocation?.artifactLocation;
      if (at?.uri) at.uri = phpFileOf(relPath(scripts, at.uri));
    }
}

const lastLine = (s: string) => s.trim().split("\n").filter(Boolean).slice(-3).join(" ").slice(0, 300);

/**
 * A copy of the project without ignored files, for scanners that know nothing of .gitignore
 * (gitleaks, trivy): they never open an ignored file, whatever its name or depth.
 */
function visibleTree(root: string, out: string): string {
  const dir = path.join(out, "tree");
  if (!existsSync(dir)) {
    mkdirSync(dir);
    copyVisibleTree(root, dir);
  }
  return dir;
}

async function runGitleaks(root: string, out: string, targets: string[], visibleOnly = false): Promise<{ findings: Finding[]; note?: string }> {
  if (!(await which("gitleaks"))) return { findings: [], note: "gitleaks not on PATH" };
  const file = path.join(out, "gitleaks.sarif");
  const common = ["--report-format", "sarif", "--report-path", file, "--redact", "--no-banner", "--exit-code", "0"];
  const findings: Finding[] = [];
  const dir = visibleOnly ? visibleTree(root, out) : root;
  for (const t of targets) {
    let r = await run("gitleaks", ["dir", t, ...common], { cwd: dir });
    if (r.exitCode !== 0 && /unknown command/i.test(r.stderr)) {
      r = await run("gitleaks", ["detect", "--no-git", "--source", t, ...common], { cwd: dir });
    }
    const sarif = readJson(file);
    if (!sarif) return { findings, note: `gitleaks produced no SARIF (exit ${r.exitCode})` };
    findings.push(...parseSarif(sarif as never, dir, "gitleaks"));
    rmSync(file, { force: true });
  }
  return { findings };
}

/** A `git worktree add` checkout: its .git is a file pointing at the main repository. */
export function isLinkedWorktree(root: string): boolean {
  try {
    return statSync(path.join(root, ".git")).isFile();
  } catch {
    return false;
  }
}

async function runOsv(root: string): Promise<{ findings: Finding[]; note?: string }> {
  if (!(await which("osv-scanner"))) return { findings: [], note: "osv-scanner not on PATH" };
  const v = (await versionOf("osv-scanner")) ?? "";
  const major = Number(/(\d+)\.\d+/.exec(v)?.[1] ?? "2");
  // levi's worktrees live under .levi/.work/, which the main checkout's .gitignore ignores, and
  // osv-scanner applies that outer .gitignore to everything inside: it would find no lockfiles.
  // In a linked worktree, scan without its ignore handling; dropIgnored() then applies the
  // worktree's own .gitignore, as everywhere else.
  const noIgnore = major >= 2 && isLinkedWorktree(root) ? ["--no-ignore"] : [];
  const args = major >= 2 ? ["scan", "source", "-r", ...noIgnore, "--format", "json", "."] : ["--format", "json", "-r", "."];
  const r = await run("osv-scanner", args, { cwd: root, timeoutMs: 20 * 60_000 });
  // exit 0 = clean, 1 = vulns found, 128 = no packages found
  if (r.exitCode === 128) return { findings: [] };
  const start = r.stdout.indexOf("{");
  if (start < 0) return { findings: [], note: `osv-scanner gave no JSON (exit ${r.exitCode}): ${r.stderr.slice(-300)}` };
  try {
    // levi's own SBOM repeats what the lockfiles say, as of an earlier run.
    return { findings: parseOsvScannerJson(JSON.parse(r.stdout.slice(start)), root).filter((f) => f.file !== ".levi/sbom.cdx.json") };
  } catch (e) {
    return { findings: [], note: `osv-scanner JSON parse failed: ${(e as Error).message}` };
  }
}

async function runTrivy(root: string, out: string, withVulns: boolean, visibleOnly: boolean): Promise<{ findings: Finding[]; note?: string }> {
  if (!(await which("trivy"))) return { findings: [], note: "trivy not on PATH" };
  const file = path.join(out, "trivy.sarif");
  const dir = visibleOnly ? visibleTree(root, out) : root;
  const scanners = withVulns ? "vuln,misconfig" : "misconfig";
  const r = await run("trivy", ["fs", "--quiet", "--format", "sarif", "--output", file, "--scanners", scanners, "."], {
    cwd: dir,
    timeoutMs: 20 * 60_000,
  });
  const sarif = readJson(file);
  if (!sarif) return { findings: [], note: `trivy produced no SARIF (exit ${r.exitCode})` };
  return { findings: parseSarif(sarif as never, dir, "trivy") };
}

/** Full repository scan with every enabled scanner. */
/**
 * CI/CD: zizmor for GitHub Actions when installed (it replaces the built-in
 * GitHub Actions rules), plus levi's own pipeline rules.
 */
async function runCi(root: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const tools = ["levi-ci"];
  let zizmorFindings: Finding[] = [];
  let note: string | undefined;
  const hasWorkflows = existsSync(path.join(root, ".github", "workflows"));
  if (hasWorkflows && (await which("zizmor"))) {
    const r = await run("zizmor", ["--format", "sarif", "--offline", "--no-exit-codes", "--no-progress", "."], { cwd: root, timeoutMs: 5 * 60_000 });
    try {
      zizmorFindings = parseSarif(JSON.parse(r.stdout.slice(r.stdout.indexOf("{"))), root, "zizmor").map((f) =>
        f.owaspTop10.length ? f : { ...f, owaspTop10: ["A03"], asvs: f.asvs.length ? f.asvs : ["V15"] },
      );
      zizmorFindings = dropLocked(root, zizmorFindings);
      tools.push("zizmor");
    } catch {
      note = `zizmor produced no SARIF (exit ${r.exitCode}); used built-in GitHub Actions rules`;
    }
  }
  const report = analyzeCi(root, { skipGithubActionsRules: tools.includes("zizmor") });
  // zizmor reports an image without a tag itself; one report of that line is enough.
  const images = new Set(zizmorFindings.filter((f) => f.ruleId.endsWith("unpinned-images")).map((f) => `${f.file}:${f.line}`));
  const own = report.findings.filter((f) => f.ruleId !== "ci.gha.image-unpinned" || !images.has(`${f.file}:${f.line}`));
  const trusted = new Set(zizmorFindings.filter((f) => f.ruleId.endsWith("use-trusted-publishing")).map((f) => f.file));
  return { findings: [...own.filter((f) => f.ruleId !== "ci.publish.long-lived-token" || !trusted.has(f.file)), ...zizmorFindings], note, tools };
}

/** zizmor reports tag references as unpinned; GitHub's actions.lock may already pin them to a commit. */
function dropLocked(root: string, findings: Finding[]): Finding[] {
  const lock = readActionsLock(root);
  if (lock.size === 0) return findings;
  return findings.filter((f) => {
    if (!/unpinned-uses/.test(f.ruleId) || !f.file || !f.line) return true;
    const line = readFileSync(path.join(root, f.file), "utf8").split("\n")[f.line - 1] ?? "";
    const uses = /\buses\s*:\s*["']?([^"'\s#]+)/.exec(line)?.[1];
    return !uses || !isLocked(lock.get(f.file), uses);
  });
}

/** MCP servers, skills, hooks and other things the repo tells agents to load; the inventory goes to the reports. */
async function runAgentTooling(root: string, approvals: string): Promise<{ findings: Finding[]; tools: string[] }> {
  const { items, findings } = scanAgentTooling(root);
  findings.push(...unapproved(items, readApprovals(approvals)));
  if (items.length) {
    const dir = new ProjectState(root).ensureReports();
    writeFileNoFollow(path.join(dir, "agent-tooling.json"), `${JSON.stringify(items, null, 2)}\n`);
  }
  return { findings, tools: ["levi-agents"] };
}

/** With what nobody has approved: a patch to such a file must not count as its approval. */
function agentToolingFindings(root: string): Finding[] {
  const { items, findings } = scanAgentTooling(root);
  return [...findings, ...unapproved(items, readApprovals(root))];
}

/** Findings in files excluded by .gitignore never enter the ledger (and so never reach an agent). */
export function dropIgnored(root: string, cfg: Config, findings: Finding[]): Finding[] {
  if (!cfg.scanners.respectGitignore) return findings;
  const files = [...new Set(findings.map((f) => f.file).filter((f): f is string => !!f))];
  const ignored = new Set([...ignoredPaths(root, files), ...untrackedDependencies(root, files)]);
  if (ignored.size === 0) return findings;
  log.debug(`dropped findings in ${ignored.size} git-ignored file(s)`);
  return findings.filter((f) => !f.file || !ignored.has(f.file));
}

export async function scanRepo(
  root: string,
  cfg: Config,
  workDir: string,
  opts: { history?: boolean; images?: string[]; /** Read what is approved from here: a change must not approve itself. */ approvalsFrom?: string } = {},
): Promise<ScanOutcome> {
  const out = tmpDir(workDir);
  const ran: string[] = [];
  const completeTools: string[] = [];
  const missingPacks: string[] = [];
  const skipped: ScanOutcome["skipped"] = [];
  const all: Finding[] = [];
  const sast = await sastBinary(cfg);
  const toolOf: Record<string, string> = { sast: sast ?? "sast", gitleaks: "gitleaks", "osv-scanner": "osv-scanner", trivy: "trivy" };
  const record = (name: string, res: { findings: Finding[]; note?: string; tools?: string[] }) => {
    if (res.note && res.findings.length === 0 && !res.tools?.length) skipped.push({ scanner: name, reason: res.note });
    else {
      ran.push(name);
      if (res.note) skipped.push({ scanner: `${name} (partly)`, reason: res.note });
      if (!res.note || res.tools) completeTools.push(...(res.tools ?? [toolOf[name] ?? name]));
    }
    all.push(...res.findings);
  };

  const track = async (name: string, start: () => Promise<Parameters<typeof record>[1]>) => {
    log.info(`  ${name}: running`);
    const since = Date.now();
    record(name, await start());
    log.info(`  ${name}: finished in ${((Date.now() - since) / 1000).toFixed(1)}s`);
  };

  try {
    const tasks: Array<Promise<void>> = [];
    if (cfg.scanners.sast !== "off")
      tasks.push(
        track("sast", async () => {
          const r = await runSast(root, cfg, workDir, out, ["."], true);
          missingPacks.push(...(r.missingPacks ?? []));
          return r;
        }),
      );
    if (cfg.scanners.secrets) tasks.push(track("gitleaks", () => runGitleaks(root, out, ["."], cfg.scanners.respectGitignore)));
    const osvAvailable = !!(await which("osv-scanner"));
    if (cfg.scanners.sca) tasks.push(track("osv-scanner", () => runOsv(root)));
    if (cfg.scanners.trivy) tasks.push(track("trivy", () => runTrivy(root, out, !(cfg.scanners.sca && osvAvailable), cfg.scanners.respectGitignore)));
    if (cfg.scanners.ci) tasks.push(track("ci", () => runCi(root)));
    if (cfg.scanners.agentTooling) tasks.push(track("agent tooling", () => runAgentTooling(root, opts.approvalsFrom ?? root)));
    if (cfg.scanners.appChecks) tasks.push(track("app checks", async () => ({ findings: scanAppChecks(root), tools: ["levi-app"] })));
    if (cfg.scanners.modelFiles) tasks.push(track("model files", async () => ({ findings: scanModelFiles(root), tools: ["levi-models"] })));
    if (cfg.scanners.eol) tasks.push(track("eol", () => runEol(root, workDir)));
    if (cfg.scanners.cryptogrep.enabled) tasks.push(track("cryptogrep", () => runCryptogrep(root, cfg, out)));
    if (cfg.scanners.ghSecure) tasks.push(track("gh-secure", () => runGhSecure(root)));
    if (cfg.scanners.github) tasks.push(track("github", () => runGithubControls(root)));
    if (cfg.scanners.gitlab) tasks.push(track("gitlab", () => runGitlabControls(root)));
    if (cfg.scanners.releases) tasks.push(track("releases", () => runReleases(root)));
    for (const [i, ref] of [...new Set(opts.images ?? [])].entries()) tasks.push(track(`image ${ref}`, () => runTrivyImage(root, ref, out, i)));
    if (opts.history) tasks.push(track("git history", () => runSecretHistory(root, out)));
    await Promise.all(tasks);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
  // Ignored files are dropped before dedupe: otherwise a finding can be merged into a copy in an
  // ignored folder (a .venv a test run created) and then disappear along with it.
  const findings = dedupe(dropIgnored(root, cfg, all));
  markUsage(root, findings);
  if (cfg.scanners.kev) {
    const { note } = await markKnownExploited(findings, path.join(workDir, "kev"));
    if (note) skipped.push({ scanner: "known-exploited check", reason: note });
  }
  return { findings, ran, completeTools, missingPacks, skipped };
}

export interface RescanResult {
  findings: Finding[];
  /** Scanners that failed to run: a finding from them cannot be confirmed gone. */
  failed: Array<{ tool: string; reason: string; configs?: string[] }>;
}

/** Re-scan specific files with SAST + secrets: used to confirm a fix removed its finding. */
export async function rescanFiles(root: string, cfg: Config, workDir: string, files: string[]): Promise<RescanResult> {
  const out = tmpDir(workDir);
  try {
    const existing = files.filter((f) => existsSync(path.join(root, f)));
    if (existing.length === 0) return { findings: [], failed: [] };
    const bin = await sastBinary(cfg);
    const [sast, secrets] = await Promise.all([
      runSast(root, cfg, workDir, out, existing),
      cfg.scanners.secrets ? runGitleaks(root, out, existing) : Promise.resolve<{ findings: Finding[]; note?: string }>({ findings: [] }),
    ]);
    const failed: RescanResult["failed"] = [];
    if (sast.note) failed.push({ tool: bin ?? "sast", reason: sast.note, configs: sast.failedConfigs });
    if (secrets.note) failed.push({ tool: "gitleaks", reason: secrets.note });
    // levi's own checks look at whole files, so a patch to one of their findings is confirmed here too.
    const own = [
      ...(cfg.scanners.ci ? analyzeCi(root).findings : []),
      ...(cfg.scanners.agentTooling ? agentToolingFindings(root) : []),
      ...(cfg.scanners.modelFiles ? scanModelFiles(root) : []),
      ...(cfg.scanners.appChecks ? scanAppChecks(root) : []),
    ].filter((f) => f.file && existing.includes(f.file));
    return { findings: dropIgnored(root, cfg, dedupe([...sast.findings, ...secrets.findings, ...own])), failed };
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

/** Re-run SCA only (after dependency changes). */
export async function rescanDependencies(root: string, cfg: Config = Config.parse({})): Promise<Finding[]> {
  return dropIgnored(root, cfg, (await runOsv(root)).findings);
}
