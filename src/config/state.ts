import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { z } from "zod";
import {
  Config,
  DepPolicy,
  Ledger,
  PriorReports,
  ProjectFacts,
  Suppressions,
  ThreatModel,
} from "./schema.js";
import { log } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import { effectiveConfig, pruneDefaults } from "./user.js";

let warnedLegacy = false;

/**
 * Everything levi knows about a project lives in <repo>/.levi/. What the team shares (settings,
 * profile, threat model) is meant to be committed. private/ (findings, reports) and .work/
 * (worktrees, scratch) are ignored by git. No keys are ever written here: they come from the environment.
 */
export class ProjectState {
  readonly root: string;
  readonly dir: string;

  constructor(root: string) {
    this.root = path.resolve(root);
    this.dir = path.join(this.root, ".levi");
  }

  p(...parts: string[]): string {
    return path.join(this.dir, ...parts);
  }

  get workDir(): string {
    return this.p(".work");
  }

  get reportsDir(): string {
    return this.shared ? this.p("reports") : this.p("private", "reports");
  }

  get ledgerFile(): string {
    return this.shared ? this.p("findings.json") : this.p("private", "findings.json");
  }

  /**
   * Whether findings and reports are where they can be committed. They stay where they are until
   * `levi findings` moves them: a changed setting alone neither hides nor publishes them.
   */
  get shared(): boolean {
    const here = existsSync(this.p("private", "findings.json"));
    const old = this.oldPlace();
    return here === old ? this.store() === "repo" : old;
  }

  /** Findings are in the shared place, and nobody has chosen that. */
  undecided(): boolean {
    return this.oldPlace() && !existsSync(this.p("private", "findings.json")) && this.store() !== "repo";
  }

  private oldPlace(): boolean {
    if (existsSync(this.p("findings.json"))) return true;
    try {
      return readdirSync(this.p("reports")).length > 0;
    } catch {
      return false;
    }
  }

  private store(): "local" | "repo" {
    try {
      return this.config().findings.store;
    } catch {
      return "local"; // an invalid config is reported where it is used
    }
  }

  /** .levi/private/, which ignores itself: it does not depend on a .gitignore the repository wrote. */
  ensurePrivate(): string {
    const dir = confineWrite(this.root, ".levi/private");
    mkdirSync(dir, { recursive: true });
    const gi = path.join(dir, ".gitignore");
    if (!lstatSync(gi, { throwIfNoEntry: false })?.isFile() || readFileSync(gi, "utf8") !== "*\n") {
      rmSync(gi, { force: true });
      writeFileNoFollow(gi, "*\n");
    }
    return dir;
  }

  /** The folder for reports, made if it is not there. */
  ensureReports(): string {
    if (!this.shared) this.ensurePrivate();
    const dir = confineWrite(this.root, path.relative(this.root, this.reportsDir));
    mkdirSync(dir, { recursive: true });
    return this.reportsDir;
  }

  writeReport(name: string, text: string): string {
    this.ensure();
    const f = path.join(this.ensureReports(), name);
    writeFileNoFollow(f, text);
    return f;
  }

  exists(): boolean {
    if (existsSync(this.p("config.yaml"))) return true;
    if (existsSync(path.join(this.root, ".seccli", "config.yaml")) && !warnedLegacy) {
      warnedLegacy = true;
      log.warn("found .seccli/ from before levi was renamed: move it with `git mv .seccli .levi`");
    }
    return false;
  }

  ensure(): void {
    mkdirSync(this.dir, { recursive: true });
    this.ensureReports();
    mkdirSync(this.workDir, { recursive: true });
    const gi = this.p(".gitignore");
    if (!existsSync(gi)) writeFileSync(gi, ".work/\nprivate/\n");
    else {
      const cur = readFileSync(gi, "utf8");
      if (!/^private\/?$/m.test(cur)) writeFileSync(gi, `${cur.replace(/\n?$/, "\n")}private/\n`);
    }
  }

  private readYaml<T extends z.ZodType>(file: string, schema: T, fallback?: unknown): z.infer<T> {
    const f = this.p(file);
    if (!existsSync(f)) {
      if (fallback === undefined) throw new Error(`${f} not found — run \`levi init\` first`);
      return schema.parse(fallback);
    }
    const raw = YAML.parse(readFileSync(f, "utf8")) ?? {};
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`${f} is invalid:\n${parsed.error.issues.map((i) => `  ${i.path.join(".")}: ${i.message}`).join("\n")}`);
    }
    return parsed.data;
  }

  private writeYaml(file: string, data: unknown, header?: string): void {
    this.ensure();
    const body = YAML.stringify(data, { lineWidth: 100 });
    writeFileSync(this.p(file), header ? `${header}\n${body}` : body);
  }

  /** The config levi runs with: defaults < ~/.config/levi/config.yaml < .levi/config.yaml, minus unapproved execution sinks. */
  config(): Config {
    this.repoConfig(); // validate the repo file with a clear error
    return effectiveConfig(this.root, this.repoConfigRaw());
  }
  /** Only what .levi/config.yaml says (with defaults): use this to edit and save it. */
  repoConfig(): Config {
    return this.readYaml("config.yaml", Config, {});
  }
  repoConfigRaw(): Record<string, unknown> {
    const f = this.p("config.yaml");
    if (!existsSync(f)) return {};
    const raw = YAML.parse(readFileSync(f, "utf8")) ?? {};
    return typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  }
  saveConfig(c: Config): void {
    // Only what differs from the defaults: the file states the project's choices, and your
    // ~/.config/levi/config.yaml still applies to everything it leaves out.
    const pruned = (pruneDefaults(c, Config.parse({})) as Record<string, unknown> | undefined) ?? {};
    this.writeYaml(
      "config.yaml",
      { version: 1, ...pruned },
      "# levi configuration for this project (defaults are left out; see README). API keys never go here: use env vars.\n# Personal settings (agents, backends) go in ~/.config/levi/config.yaml.",
    );
  }

  depPolicy(): DepPolicy {
    return this.readYaml("dep-policy.yaml", DepPolicy, {});
  }
  saveDepPolicy(d: DepPolicy): void {
    this.writeYaml("dep-policy.yaml", d, "# Supply-chain gate for dependency updates. See `levi deps --help`.");
  }

  project(): ProjectFacts {
    return this.readYaml("project.yaml", ProjectFacts);
  }
  saveProject(p: ProjectFacts): void {
    this.writeYaml("project.yaml", p, "# Project facts detected by `levi init` and confirmed by the owner.");
  }

  /** Prior security reports, from wherever they are kept (see config.reports.store). */
  priorReports(): PriorReports {
    for (const f of ["private/prior-reports.yaml", "prior-reports.yaml"]) {
      if (existsSync(this.p(f))) return this.readYaml(f, PriorReports);
    }
    return PriorReports.parse({});
  }
  savePriorReports(r: PriorReports, store: "local" | "repo"): string {
    const file = store === "local" ? "private/prior-reports.yaml" : "prior-reports.yaml";
    const other = store === "local" ? "prior-reports.yaml" : "private/prior-reports.yaml";
    this.ensurePrivate();
    this.writeYaml(
      file,
      r,
      store === "local"
        ? "# Findings from earlier security testing. Kept out of git (.levi/private/); set reports.store: repo to commit."
        : "# Findings from earlier security testing. Committed: anyone who can read the repo can read these.",
    );
    if (existsSync(this.p(other))) rmSync(this.p(other));
    return this.p(file);
  }

  threatModel(): ThreatModel | null {
    if (!existsSync(this.p("threat-model.yaml"))) return null;
    return this.readYaml("threat-model.yaml", ThreatModel);
  }
  saveThreatModel(t: ThreatModel): void {
    this.writeYaml("threat-model.yaml", t, "# Source of truth for threat-model.md. Edit here, then `levi init --render`.");
  }

  suppressions(): Suppressions {
    const s = this.readYaml("suppressions.yaml", Suppressions, {});
    for (const sup of s.suppressions) {
      if (sup.expires !== undefined && !Number.isFinite(Date.parse(sup.expires))) {
        log.warn(`suppressions.yaml: "${sup.match}" has an invalid expires date (${sup.expires}); it is treated as expired`);
      }
    }
    return s;
  }
  saveSuppressions(s: Suppressions): void {
    this.writeYaml("suppressions.yaml", s, "# Accepted risks. Each needs a reason, an owner and ideally an expiry date.");
  }

  ledger(): Ledger {
    const f = this.ledgerFile;
    if (!existsSync(f)) return { version: 1, updatedAt: new Date().toISOString(), findings: [] };
    return Ledger.parse(JSON.parse(readFileSync(f, "utf8")));
  }
  saveLedger(l: Ledger): void {
    this.ensure();
    // Stable order keeps diffs of the committed ledger small.
    l.findings.sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
    writeFileNoFollow(confineWrite(this.root, path.relative(this.root, this.ledgerFile)), `${JSON.stringify(l, null, 2)}\n`);
  }

  writeText(rel: string, text: string): string {
    this.ensure();
    const f = this.p(rel);
    mkdirSync(path.dirname(f), { recursive: true });
    writeFileSync(f, text);
    return f;
  }
}
