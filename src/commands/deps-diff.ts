import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { type BackendName, DepPolicy } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { pkgKey } from "../deps/ecosystems.js";
import type { Candidate } from "../deps/evidence.js";
import { compareLocks, type LockedPackage, lockKind, readLock } from "../deps/lock-sources.js";
import { declaredNames, type ManifestChange, manifestChange, manifestKind } from "../deps/manifests.js";
import type { Verdict } from "../deps/gate.js";
import { run } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";
import { bold, log } from "../util/log.js";
import { agentFor, decide, type DepDecision, printDecision } from "./deps.js";
import { mapLimit } from "../util/pool.js";

export interface DepsDiffOptions {
  head?: string;
  backend?: BackendName;
  agent: boolean;
  json?: boolean;
}

async function git(root: string, args: string[]): Promise<string> {
  const r = await run("git", args, { cwd: root, timeoutMs: 60_000, quiet: true });
  if (r.exitCode !== 0) throw new Error(`git ${args[0]} failed: ${r.stderr.trim().slice(0, 300)}`);
  return r.stdout;
}

async function commitOf(root: string, ref: string): Promise<string> {
  const r = await run("git", ["rev-parse", "--verify", "--quiet", "--end-of-options", `${ref}^{commit}`], { cwd: root, timeoutMs: 30_000, quiet: true });
  if (r.exitCode !== 0) throw new Error(`"${ref}" is not a commit here. In CI, fetch it first (actions/checkout with fetch-depth: 0).`);
  return r.stdout.trim();
}

interface Snapshot {
  locks: Map<string, LockedPackage[]>;
  /** Lockfiles that exist but could not be read, with their content id. */
  unreadable: Map<string, string>;
  /** Names that the lockfiles link to directories of the project. */
  local: Set<string>;
}

function parseInto(s: Snapshot, file: string, text: string, id: string): void {
  try {
    const r = readLock(file, text);
    s.locks.set(file, r.packages);
    for (const n of r.local) s.local.add(n);
  } catch (e) {
    s.unreadable.set(file, `${id} (${(e as Error).message.slice(0, 120)})`);
  }
}

async function atCommit(root: string, commit: string): Promise<Snapshot> {
  const s: Snapshot = { locks: new Map(), unreadable: new Map(), local: new Set() };
  for (const row of (await git(root, ["ls-tree", "-r", "-z", "--full-tree", commit])).split("\0")) {
    const m = /^(\d+) (\w+) ([0-9a-f]+)\t([\s\S]+)$/.exec(row);
    if (!m || m[2] !== "blob" || skipped(m[4]!)) continue;
    const kind = lockKind(m[4]!);
    if (!kind) continue;
    // A link's blob is only a path: what it points at is not in this commit's lockfile.
    if (kind !== "read" || m[1] === "120000") s.unreadable.set(m[4]!, m[3]!);
    else parseInto(s, m[4]!, await git(root, ["cat-file", "blob", m[3]!]), m[3]!);
  }
  return s;
}

async function inWorkingTree(root: string): Promise<Snapshot> {
  const s: Snapshot = { locks: new Map(), unreadable: new Map(), local: new Set() };
  for (const f of visibleFiles(root) ?? []) {
    const kind = skipped(f) ? null : lockKind(f);
    if (!kind) continue;
    const abs = path.join(root, f);
    const st = lstatSync(abs, { throwIfNoEntry: false });
    if (!st) continue; // deleted
    const id = st.isFile() ? (await git(root, ["hash-object", "--no-filters", "--", f])).trim() : "link";
    if (kind !== "read" || !st.isFile()) s.unreadable.set(f, id);
    else parseInto(s, f, readFileSync(abs, "utf8"), id);
  }
  return s;
}

const skipped = (f: string) => f.split("/").includes("node_modules");

/** Test data and examples: a manifest there is not what the project installs. */
const NOT_SHIPPED = /(^|\/)(tests?|__tests__|fixtures?|examples?|testdata)\//;

/** What changed manifests ask for that no lockfile covers. */
async function changedManifests(root: string, start: string, head: string | null, after: Snapshot): Promise<ManifestChange & { declared: Set<string> }> {
  const names = (await git(root, ["diff", "--name-only", "-z", "--no-renames", start, ...(head ? [head] : []), "--"])).split("\0");
  if (!head) names.push(...(await git(root, ["ls-files", "--others", "--exclude-standard", "-z"])).split("\0"));
  const files = [...new Set(names)].filter((f) => f && !skipped(f) && manifestKind(f));
  const out = { held: [], packages: [], declared: new Set<string>() } as ManifestChange & { declared: Set<string> };
  const blob = async (commit: string, f: string): Promise<{ text?: string; link?: boolean }> => {
    const m = /^(\d+) blob ([0-9a-f]+)\t/.exec(await git(root, ["ls-tree", "--full-tree", commit, "--", `:(literal)${f}`]));
    return !m ? {} : m[1] === "120000" ? { link: true } : { text: await git(root, ["cat-file", "blob", m[2]!]) };
  };
  const notShipped = files.filter((f) => NOT_SHIPPED.test(f));
  if (notShipped.length) log.info(`not checked, as test data or examples: ${notShipped.slice(0, 5).join(", ")}${notShipped.length > 5 ? ` and ${notShipped.length - 5} more` : ""}`);
  for (const f of files.filter((x) => !NOT_SHIPPED.test(x))) {
    let now: { text?: string; link?: boolean };
    if (head) now = await blob(head, f);
    else {
      const st = lstatSync(path.join(root, f), { throwIfNoEntry: false });
      now = !st ? {} : st.isFile() ? { text: readFileSync(path.join(root, f), "utf8") } : { link: true };
    }
    if (now.link) out.held.push({ what: f, why: "is a link now, not followed" });
    if (now.text === undefined) continue; // deleted
    for (const n of declaredNames(f, now.text)) out.declared.add(n.toLowerCase());
    const r = manifestChange(f, (await blob(start, f)).text ?? null, now.text, after.locks, [...after.unreadable.keys()], after.local);
    out.held.push(...r.held);
    out.packages.push(...r.packages);
  }
  return out;
}

/** The policy as it was at `commit`: a change must not be able to relax its own gate. */
async function policyAt(root: string, commit: string): Promise<DepPolicy> {
  const r = await run("git", ["cat-file", "blob", `${commit}:.levi/dep-policy.yaml`], { cwd: root, timeoutMs: 30_000, quiet: true });
  if (r.exitCode !== 0) {
    log.info("no .levi/dep-policy.yaml in the base: using levi's default policy");
    return DepPolicy.parse({});
  }
  return DepPolicy.parse(YAML.parse(r.stdout) ?? {});
}

/**
 * `levi deps diff <base>`: gate every package that a branch, pull request or coding agent added or
 * changed in a lockfile, and hold what a manifest asks for without one. Exit code 3 on block, 2 on hold, so CI fails on either.
 */
export async function depsDiff(root: string, baseRef: string, opts: DepsDiffOptions): Promise<number> {
  const top = (await git(root, ["rev-parse", "--show-toplevel"])).trim();
  const base = await commitOf(top, baseRef);
  const head = opts.head ? await commitOf(top, opts.head) : null;
  // Compare with where the branch started, so work merged into the base since then is not blamed on it.
  const mb = await run("git", ["merge-base", base, head ?? "HEAD"], { cwd: top, timeoutMs: 30_000, quiet: true });
  if (mb.exitCode !== 0) log.warn(`no common ancestor with ${baseRef} (shallow clone?): comparing with ${baseRef} itself`);
  const start = mb.exitCode === 0 ? mb.stdout.trim() : base;

  const policy = await policyAt(top, base);
  const before = await atCommit(top, start);
  const after = head ? await atCommit(top, head) : await inWorkingTree(top);
  const { packages, swapped } = compareLocks(before.locks, after.locks);

  const held: Array<{ what: string; why: string }> = [];
  for (const [f, id] of after.unreadable)
    if (before.unreadable.get(f) !== id)
      held.push({ what: f, why: `changed, and levi ${lockKind(f) === "listed" ? "has no sources to check packages of this kind" : "cannot read this lockfile"}: check its packages by hand` });
  for (const p of swapped) held.push({ what: `${pkgKey(p)}@${p.version}`, why: "same version, but its download location or hash changed in the lockfile" });
  const manifests = await changedManifests(top, start, head, after);
  held.push(...manifests.held);
  const known = new Set(packages.map((p) => `${pkgKey(p)}@${p.version}`));
  const direct = manifests.packages.filter((p) => !known.has(`${pkgKey(p)}@${p.version}`));
  if (direct.length) log.warn(`${direct.length} Maven package(s) come from build files without a lockfile: what they pull in is not checked`);
  const gated = [...packages, ...new Map(direct.map((p) => [`${pkgKey(p)}@${p.version}`, p])).values()].filter((p) => {
    if (!p.elsewhere || policy.trusted.includes(pkgKey(p))) return true;
    held.push({ what: `${pkgKey(p)}@${p.version}`, why: `comes from ${p.elsewhere}, not the public registry: the gate has nothing to check it against` });
    return false;
  });

  if (gated.length === 0 && held.length === 0) {
    if (opts.json) console.log(JSON.stringify({ base: start, decisions: [], held: [] }, null, 2));
    log.ok(`no dependency changes since ${start.slice(0, 10)}`);
    return 0;
  }
  log.step(`gating ${gated.length} added or changed package(s) since ${start.slice(0, 10)}`);
  const state = new ProjectState(root);
  state.ensure();
  const cfg = state.config(); // without a project: your own settings
  const agent = opts.agent && gated.length ? await agentFor(root, state, cfg, policy, opts.backend) : null;
  const decisions: DepDecision[] = await mapLimit(gated, 4, (p) => {
    const c: Candidate = { ecosystem: p.ecosystem, name: p.name, version: p.version, from: p.from, reason: "transitive", direct: manifests.declared.has(p.name.toLowerCase()) };
    return decide(c, policy, agent);
  });

  const count = (v: Verdict) => decisions.filter((d) => d.final === v).length;
  if (opts.json) console.log(JSON.stringify({ base: start, decisions, held }, null, 2));
  else {
    for (const v of ["block", "hold", "allow"] as const) decisions.filter((d) => d.final === v).forEach(printDecision);
    for (const h of held) log.warn(`hold  ${h.what}: ${h.why}`);
    log.info(bold(`\nallow ${count("allow")} · hold ${count("hold") + held.length} · block ${count("block")}`));
  }
  return count("block") ? 3 : count("hold") + held.length ? 2 : 0;
}
