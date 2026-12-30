import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { type BackendName, DepPolicy } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { addPackage, installLocked, type Manager, MANAGERS, managerOf, versionToInstall } from "../deps/add.js";
import { ECOSYSTEMS } from "../deps/ecosystems.js";
import type { Candidate } from "../deps/evidence.js";
import { lockKind } from "../deps/lock-sources.js";
import { lockDiff, readLockfiles, readLockfilesChecked } from "../deps/lockfile.js";
import { git } from "../git/clones.js";
import { commitAll, createWorktree, headOf, isGitRepo, removeWorktree, runStamp } from "../git/worktree.js";
import { isIgnored } from "../util/gitignore.js";
import { bold, log } from "../util/log.js";
import { mapLimit } from "../util/pool.js";
import { agentFor, applyDecisions, decide, DEP_FILE, type DepDecision, printDecision } from "./deps.js";
import { parseQuery } from "./deps-search.js";

export interface InstallOptions {
  dev?: boolean;
  dryRun?: boolean;
  agent: boolean;
  backend?: BackendName;
  json?: boolean;
}

const NAME = { npm: /^(@[a-z0-9~][\w.~-]*\/)?[a-z0-9~_][\w.~-]*$/i, pypi: /^[a-z0-9]([\w.-]*[a-z0-9])?$/i };
/** Exactly one version: "1.2.3", "2.0.0-rc.1". No range, tag, address or alias. */
const VERSION = /^\d[\w.+-]*$/;

/** "express", "express@5.1.0", "pypi:requests==2.32.3" or a purl. */
function wanted(text: string, dir: string): { ecosystem: "npm" | "pypi"; name: string; version?: string } {
  const q = parseQuery(text.replace(/^([^@=]+)==/, "$1@"));
  const type = q.type ?? (existsSync(path.join(dir, "package.json")) ? (existsSync(path.join(dir, "uv.lock")) ? null : "npm") : "pypi");
  if (!type) throw new Error(`"${text}": this directory has npm and Python packages: write npm:${q.name} or pypi:${q.name}`);
  const eco = Object.values(ECOSYSTEMS).find((e) => e.purl === type)?.id;
  if (eco !== "npm" && eco !== "pypi") throw new Error(`"${text}": levi deps install adds npm and PyPI packages, not ${type}`);
  if (!NAME[eco].test(q.name)) throw new Error(`"${text}" is not a package name on ${eco === "npm" ? "npm" : "PyPI"}: levi installs from the public registry only`);
  if (q.range || (q.version && !VERSION.test(q.version))) throw new Error(`"${text}": name one exact version, or none for the newest that is old enough`);
  return { ecosystem: eco, name: q.name, ...(q.version ? { version: q.version } : {}) };
}

const isFile = (f: string) => !!lstatSync(f, { throwIfNoEntry: false })?.isFile();
const text = (f: string) => (isFile(f) ? readFileSync(f, "utf8") : null);
const put = (f: string, s: string | null) => (s === null ? rmSync(f, { force: true }) : writeFileSync(f, s));

/**
 * `levi deps install`: gate the packages you name and everything they pull in, on a branch that is
 * thrown away; only when all of it passes do the manifest and lockfile change here and is it
 * installed. Exit code 3 on block, 2 on hold, 1 when the install itself failed.
 */
export async function depsInstall(root: string, words: string[], o: InstallOptions): Promise<number> {
  if (!(await isGitRepo(root))) throw new Error(`${root} is not a git repository: levi tries the change on a branch first`);
  const asks = words.map((w) => wanted(w, root));
  const twice = asks.find((a, i) => asks.findIndex((b) => b.ecosystem === a.ecosystem && b.name === a.name) !== i);
  if (twice) throw new Error(`${twice.name} is named twice`);
  const managers = new Map(asks.map((a) => [a.ecosystem, managerOf(root, a.ecosystem)]));
  for (const m of managers.values()) {
    for (const f of [MANAGERS[m].manifest, MANAGERS[m].lock]) {
      if (!isFile(path.join(root, f))) throw new Error(`${f} is a link: levi does not write through it`);
      if (isIgnored(root, f)) throw new Error(`${f} is in .gitignore, so levi cannot try the change on a branch`);
    }
  }

  const state = new ProjectState(root);
  const cfg = state.config();
  const policy = state.exists() ? state.depPolicy() : DepPolicy.parse({});
  state.ensure();
  const agent = o.agent ? await agentFor(root, state, cfg, policy, o.backend) : null;

  const locked = readLockfiles(root);
  const candidates = await mapLimit(asks, 4, async (a): Promise<Candidate> => {
    const version = a.version ?? (await versionToInstall(a.ecosystem, a.name, policy.cooldownDays));
    if (!version) throw new Error(`${a.ecosystem}:${a.name} is not on the public registry, or has no stable version: check the spelling`);
    const have = [...new Set(locked.filter((p) => p.ecosystem === a.ecosystem && p.name === a.name).map((p) => p.version))];
    return { ecosystem: a.ecosystem, name: a.name, version, reason: "manual", ...(have.length === 1 && have[0] !== version ? { from: have[0] } : {}) };
  });
  log.step(`gating ${candidates.length} package(s), cooldown ${policy.cooldownDays}d`);
  const decisions = await mapLimit(candidates, 4, (c) => decide(c, policy, agent));
  decisions.forEach(printDecision);

  const done = (installed: boolean, code?: number): number => {
    if (o.json) console.log(JSON.stringify({ installed, decisions }, null, 2));
    return code ?? verdictCode(decisions);
  };
  const refused = () => {
    log.warn("nothing was installed or changed");
    if (!decisions.some((d) => d.final === "block") && !agent)
      log.info("Unclear cases are held when no agent reviews them: run it with an agent, or list packages you have checked yourself under `trusted` in .levi/dep-policy.yaml.");
    return done(false);
  };
  if (verdictCode(decisions)) return refused();

  const prefix = (await git(root, ["rev-parse", "--show-prefix"])).trim();
  const top = path.resolve(root, (await git(root, ["rev-parse", "--show-cdup"])).trim());
  const wt = await createWorktree(root, state.workDir, `${cfg.output.branchPrefix}install-${runStamp()}`, cfg.fix.worktreeDir);
  try {
    // Start from the manifests and lockfiles as they are here, committed or not.
    const list = (out: string) => out.split("\0").filter((f) => f && isDepFile(f));
    const own = [...list(await git(top, ["diff", "--name-only", "-z", "HEAD"])), ...list(await git(top, ["ls-files", "--others", "--exclude-standard", "-z"]))];
    const mine = new Map([...list(await git(top, ["ls-files", "-z"])), ...own].map((f) => [f, text(path.join(top, f))]));
    let differs = false;
    for (const f of own) {
      const [here, there] = [text(path.join(top, f)), path.join(wt.path, f)];
      if (here === text(there)) continue;
      mkdirSync(path.dirname(there), { recursive: true });
      put(there, here);
      differs = true;
    }
    if (differs) await commitAll(wt.path, "levi: files as they are in the checkout", null);
    const start = await headOf(wt.path);

    log.step("resolving, and gating everything they pull in (nothing is installed yet)");
    for (const d of decisions) d.candidate = { ...d.candidate, dir: prefix || "." };
    await applyDecisions(wt, decisions, policy, agent, false, (cwd, c) => addPackage(cwd, c, managers.get(c.ecosystem as "npm" | "pypi")!, !!o.dev, policy));
    if (verdictCode(decisions)) return refused();

    const changed = (await git(wt.path, ["diff", "--name-only", "-z", start, "HEAD"])).split("\0").filter(Boolean);
    const odd = changed.filter((f) => !isDepFile(f));
    if (odd.length) throw new Error(`adding the packages also changed ${odd.slice(0, 5).join(", ")}: not used`);
    if (o.dryRun) {
      log.ok(`everything passed; without --dry-run this would change ${changed.join(", ") || "nothing"} and install`);
      return done(false);
    }

    const before = new Map(changed.map((f) => [f, mine.get(f) ?? null]));
    for (const f of changed) {
      if (existsSync(path.join(top, f)) && !isFile(path.join(top, f))) throw new Error(`${f} is a link: levi does not write through it`);
      if (before.get(f) !== text(path.join(top, f))) throw new Error(`${f} changed while levi was checking: nothing was installed, run it again`);
    }
    for (const f of changed) put(path.join(top, f), text(path.join(wt.path, f)));
    const back = () => before.forEach((s, f) => put(path.join(top, f), s));

    for (const m of new Set<Manager>(managers.values())) {
      const gated = readLockfiles(root, [MANAGERS[m].lock]);
      log.step(`installing with ${m} (install scripts disabled)`);
      const r = await installLocked(root, m, policy.safeChain);
      const now = readLockfilesChecked(root, [MANAGERS[m].lock]);
      const { added, changed: moved } = lockDiff(gated, now.packages);
      const slipped = [...added, ...moved];
      if (r.applied && !slipped.length && !now.errors.length) continue;
      back();
      log.error(
        r.applied
          ? `${m} installed something else than what was checked (${
              slipped
                .slice(0, 5)
                .map((p) => `${p.name}@${p.version}`)
                .join(", ") || "its lockfile cannot be read"
            }): the manifest and lockfile were put back, reinstall from them`
          : `${r.detail}\nThe manifest and lockfile were put back; some packages may already be in place.`,
      );
      return done(false, 1);
    }
    log.ok(`installed ${decisions.map((d) => bold(`${d.candidate.name}@${d.candidate.version}`)).join(", ")}${changed.length ? `; changed ${changed.join(", ")} (not committed)` : ""}`);
    if (managers.has("npm")) log.info("Install scripts did not run. If a package needs its own, run it yourself after a look: npm rebuild <name>, or pnpm approve-builds.");
    return done(true);
  } finally {
    await removeWorktree(root, wt, true);
  }
}

const isDepFile = (f: string) => DEP_FILE.test(path.posix.basename(f)) || lockKind(f) !== null;
const verdictCode = (ds: DepDecision[]) => (ds.some((d) => d.final === "block") ? 3 : ds.some((d) => d.final !== "allow") ? 2 : 0);
