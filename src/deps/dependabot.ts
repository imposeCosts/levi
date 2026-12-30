import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { type EcosystemId, Severity, severityRank } from "../config/schema.js";
import { git, REPO } from "../git/clones.js";
import { get, getAll, GH } from "../scanners/github.js";
import { run } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";
import { mapLimit } from "../util/pool.js";
import { confine } from "../util/paths.js";
import { compareVersions } from "./candidates.js";
import { ECOSYSTEMS } from "./ecosystems.js";
import type { Candidate } from "./evidence.js";
import { compareLocks, type LockedPackage, lockedPackages, lockKind } from "./lock-sources.js";
import { manifestKind } from "./manifests.js";
import { parseRange, type Range, satisfies } from "./ranges.js";
import { listedKey, purlType } from "./sbom.js";

/**
 * What Dependabot reports for repositories on github.com: its alerts, and the pull requests it
 * opened. Everything here is read with your own gh login and changes nothing. The text of alerts and
 * pull requests is untrusted: names, versions and paths are checked, titles are never read.
 */
export interface Alert {
  number: number;
  severity: Severity;
  ecosystem: string;
  name: string;
  manifest: string;
  range: string;
  fixed?: string;
  id: string;
  malware: boolean;
}

export interface BotPr {
  number: number;
  /** null: no checks, or not finished. */
  checks: "pass" | "fail" | null;
}

export interface RepoWork {
  repo: string;
  branch: string;
  alerts: Alert[];
  prs: BotPr[];
  /** Things levi leaves to you, known without the code. */
  manual: string[];
  /** Why levi does nothing here. */
  skip?: string;
  /** Something could not be read: the overview is not complete. */
  unread: string[];
}

const NAME = /^(?!.*\.\.)[@A-Za-z0-9][\w.@/:~+-]{0,213}$/;
const VERSION = /^v?\d[\w.+!-]{0,99}$/;
const OF_GITHUB = new Map(Object.values(ECOSYSTEMS).map((e) => [e.ghsa, e.id] as const));

type RawAlert = {
  number?: unknown;
  repo?: unknown;
  ecosystem?: unknown;
  name?: unknown;
  manifest?: unknown;
  severity?: unknown;
  range?: unknown;
  fixed?: unknown;
  id?: unknown;
  summary?: unknown;
  kind?: unknown;
};
const FIELDS =
  "{number, repo: .repository.full_name, ecosystem: .dependency.package.ecosystem, name: .dependency.package.name, manifest: .dependency.manifest_path, severity: .security_vulnerability.severity, range: .security_vulnerability.vulnerable_version_range, fixed: .security_vulnerability.first_patched_version.identifier, id: .security_advisory.ghsa_id, summary: .security_advisory.summary, kind: .security_advisory.classification}";

/** null when a field is not what it should be: a name with other characters never reaches a command. */
export function readAlert(a: RawAlert): Alert | null {
  const s = (v: unknown) => (typeof v === "string" ? v : "");
  const severity = Severity.safeParse(s(a.severity));
  const manifest = s(a.manifest).replace(/^\//, "");
  if (!severity.success || !NAME.test(s(a.name)) || !Number.isInteger(a.number) || !/^[\w-]+$/.test(s(a.ecosystem))) return null;
  if (!manifest || path.posix.normalize(manifest) !== manifest || manifest.startsWith("..") || /[\0-\x1f\\]/.test(manifest)) return null;
  const fixed = s(a.fixed);
  return {
    number: a.number as number,
    severity: severity.data,
    ecosystem: s(a.ecosystem),
    name: s(a.name),
    manifest,
    range: s(a.range).slice(0, 300),
    fixed: VERSION.test(fixed) ? fixed : undefined,
    id: /^GHSA(-[a-z0-9]{4}){3}$/.test(s(a.id)) ? s(a.id) : "advisory",
    malware: s(a.kind) === "malware" || /^malware in /i.test(s(a.summary)),
  };
}

function readAlerts(raw: RawAlert[]): { alerts: Alert[]; odd: number } {
  const alerts = raw.map(readAlert).filter((a): a is Alert => !!a);
  return { alerts, odd: raw.length - alerts.length };
}

type RawPr = {
  number?: number;
  author?: { login?: string; is_bot?: boolean };
  isCrossRepository?: boolean;
  headRefName?: string;
  statusCheckRollup?: Array<{ conclusion?: string; state?: string; status?: string }>;
};

/** Only what GitHub itself says about the author counts: anyone can name a branch "dependabot/…". */
export const byDependabot = (p: RawPr) => p.author?.is_bot === true && p.author.login === "app/dependabot" && p.isCrossRepository === false && Number.isInteger(p.number);

async function prs(cwd: string, repo: string, filter: string[]): Promise<RawPr[] | string> {
  const r = await run("gh", ["pr", "list", "-R", `github.com/${repo}`, "--state", "open", "--limit", "200", ...filter, "--json", "number,author,isCrossRepository,headRefName,statusCheckRollup"], {
    ...GH,
    cwd,
    timeoutMs: 60_000,
  });
  try {
    if (r.exitCode === 0) return JSON.parse(r.stdout) as RawPr[];
  } catch {
    /* below */
  }
  return r.stderr.trim().split("\n")[0]?.slice(0, 200) || "gh gave no answer";
}

const checksOf = (p: RawPr): BotPr["checks"] => {
  const all = (p.statusCheckRollup ?? []).map((c) => (c.conclusion || c.state || "").toUpperCase());
  if (all.some((c) => ["FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE", "ACTION_REQUIRED"].includes(c))) return "fail";
  return all.length && all.every((c) => ["SUCCESS", "NEUTRAL", "SKIPPED"].includes(c)) ? "pass" : null;
};

/** One repository. `alerts`: already read, for an organisation. */
export async function readRepo(cwd: string, repo: string, prefix: string, given?: { alerts: Alert[]; odd: number }): Promise<RepoWork> {
  const w: RepoWork = { repo, branch: "", alerts: [], prs: [], manual: [], unread: [] };
  if (!REPO.test(repo)) return { ...w, skip: "not a repository name" };
  const info = await get<{ archived?: boolean; default_branch?: string; permissions?: { push?: boolean } }>(cwd, `repos/${repo}`);
  if (!info.ok) return { ...w, skip: `could not be read: ${info.message}` };
  w.branch = info.data.default_branch ?? "";
  if (!w.branch || w.branch.startsWith("-")) return { ...w, skip: "no default branch" };
  const [alerts, bot, own] = await Promise.all([
    given
      ? Promise.resolve({ ok: true as const, data: given })
      : getAll<RawAlert>(cwd, `repos/${repo}/dependabot/alerts?state=open&per_page=100`, FIELDS).then((r) => (r.ok ? { ok: true as const, data: readAlerts(r.data) } : r)),
    prs(cwd, repo, ["--author", "app/dependabot"]),
    prs(cwd, repo, ["--search", `head:${prefix}dependabot-`]),
  ]);
  if (alerts.ok) {
    w.alerts = alerts.data.alerts;
    if (alerts.data.odd) w.unread.push(`${alerts.data.odd} alert(s) in a form levi does not accept`);
  } else w.unread.push(`alerts: ${alerts.message}`);
  if (typeof bot === "string") w.unread.push(`pull requests: ${bot}`);
  else w.prs = bot.filter(byDependabot).map((p) => ({ number: p.number!, checks: checksOf(p) }));

  if (info.data.archived) return { ...w, skip: "archived" };
  if (info.data.permissions?.push !== true) return { ...w, skip: "you cannot push here" };
  const open = typeof own === "string" ? undefined : own.find((p) => p.isCrossRepository === false && p.headRefName?.startsWith(`${prefix}dependabot-`));
  if (open) return { ...w, skip: `levi's pull request #${open.number} is still open: merge or close it first` };
  return w;
}

/** Every repository of an organisation with an open alert or a Dependabot pull request. */
const WATCHED =
  "query($org:String!,$endCursor:String){organization(login:$org){repositories(first:100,after:$endCursor,isArchived:false){nodes{nameWithOwner hasVulnerabilityAlertsEnabled} pageInfo{hasNextPage endCursor}}}}";

/** Repositories of an organisation where Dependabot reports nothing because its alerts are switched off. */
async function alertsOff(cwd: string, org: string): Promise<string[]> {
  const jq = ".data.organization.repositories.nodes[] | select(.hasVulnerabilityAlertsEnabled == false) | .nameWithOwner";
  const r = await run("gh", ["api", "graphql", "--hostname", "github.com", "--paginate", "-f", `org=${org}`, "-f", `query=${WATCHED}`, "--jq", jq], { ...GH, cwd, timeoutMs: 120_000 });
  if (r.exitCode !== 0) throw new Error((r.stderr.trim().split("\n")[0] ?? "").replace(/^gh: /, "").slice(0, 200));
  return r.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => REPO.test(l))
    .sort();
}

export async function readOrg(cwd: string, org: string, prefix: string): Promise<{ repos: RepoWork[]; unread: string[]; off: string[] }> {
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(org)) throw new Error(`"${org}" is not the name of an organisation`);
  const r = await getAll<RawAlert>(cwd, `orgs/${org}/dependabot/alerts?state=open&per_page=100`, FIELDS);
  if (!r.ok)
    throw new Error(
      `the alerts of ${org} could not be read (${r.message}). GitHub shows them only to owners and security managers of an organisation; name the repositories instead: levi dependabot --repo ${org}/<name>`,
    );
  const by = new Map<string, RawAlert[]>();
  for (const a of r.data) {
    const repo = String(a.repo ?? "");
    if (REPO.test(repo)) by.set(repo, [...(by.get(repo) ?? []), a]);
  }
  const unread: string[] = [];
  const s = await run("gh", ["search", "prs", "--owner", org, "--author", "app/dependabot", "--state", "open", "--limit", "1000", "--json", "repository"], { ...GH, cwd, timeoutMs: 120_000 });
  try {
    if (s.exitCode !== 0) throw new Error(s.stderr.trim().split("\n")[0]);
    for (const p of JSON.parse(s.stdout) as Array<{ repository?: { nameWithOwner?: string } }>) {
      const repo = p.repository?.nameWithOwner ?? "";
      if (REPO.test(repo) && !by.has(repo)) by.set(repo, []);
    }
  } catch (e) {
    unread.push(`repositories that only have pull requests: ${(e as Error).message.slice(0, 200)}`);
  }
  const off = await alertsOff(cwd, org).catch((e: Error) => {
    unread.push(`which repositories have Dependabot alerts switched off: ${e.message}`);
    return [];
  });
  return { off, repos: await mapLimit([...by], 6, ([repo, raw]) => readRepo(cwd, repo, prefix, readAlerts(raw))), unread };
}

const idOf = (ecosystem: EcosystemId, name: string) => listedKey({ type: purlType(ecosystem), name });
const plain = (v: string) => v.replace(/^v/, "");
export const label = (a: { name: string; manifest: string }) => `${a.name} (${a.manifest})`;

/** Alerts levi can turn into an update, and for the rest what you have to do. */
export function sortAlerts(alerts: Alert[]): { usable: Array<Alert & { eco: EcosystemId }>; manual: string[] } {
  const usable: Array<Alert & { eco: EcosystemId }> = [];
  const manual = new Set<string>();
  for (const a of alerts) {
    const eco = OF_GITHUB.get(a.ecosystem);
    if (a.malware) manual.add(`${label(a)} is malware: remove it, and treat every secret on machines that installed it as stolen`);
    else if (!eco) manual.add(`${label(a)}: levi does not update ${a.ecosystem} packages`);
    else if (!a.fixed) manual.add(`${label(a)}: ${a.id} has no fixed version`);
    else usable.push({ ...a, eco });
  }
  return { usable, manual: [...manual] };
}

/** A change Dependabot proposes in one directory. */
export interface PrChange {
  pr: number;
  dir: string;
  ecosystem: EcosystemId;
  name: string;
  version: string;
  from?: string;
}

/**
 * What a pull request of Dependabot changes, from its lockfiles. Its commits are fetched and read,
 * never checked out, run or merged.
 */
export async function readPr(root: string, base: string, pr: number): Promise<{ changes: PrChange[]; why?: string }> {
  const ref = `refs/levi/pull/${pr}`;
  try {
    await git(root, ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "origin", `+refs/pull/${pr}/head:${ref}`], true);
    const head = await git(root, ["rev-parse", "--verify", `${ref}^{commit}`]);
    const from = await git(root, ["merge-base", base, head]);
    const files = (await git(root, ["diff", "--name-only", "-z", "--no-renames", from, head])).split("\0").filter(Boolean);
    const show = (at: string, f: string) => git(root, ["show", `${at}:${f}`]).catch(() => null);
    const changes: PrChange[] = [];
    let locks = 0;
    for (const f of files.filter((x) => lockKind(x) === "read")) {
      locks++;
      const dir = path.posix.dirname(f);
      const [before, after] = [await show(from, f), await show(head, f)];
      if (after === null) continue;
      const map = (text: string | null) => new Map<string, LockedPackage[]>([[f, text === null ? [] : lockedPackages(f, text)]]);
      const { packages } = compareLocks(map(before), map(after));
      // Dependabot moves the packages it names; what those pull in is not a request of its own.
      const asked = new Set<string>();
      for (const m of (await git(root, ["ls-tree", "--name-only", "-z", head, "--", dir === "." ? "./" : `${dir}/`])).split("\0")) {
        const kind = m && lockKind(m) === null ? manifestKind(path.posix.basename(m)) : null;
        const text = kind ? await show(head, m) : null;
        if (kind && text) for (const d of kind.parse(text)) asked.add(idOf(kind.ecosystem, d.name));
      }
      const direct = packages.filter((p) => asked.has(idOf(p.ecosystem, p.name)) || path.posix.basename(f).startsWith("requirements"));
      for (const p of direct.length ? direct : packages.length === 1 ? packages : []) {
        if (NAME.test(p.name) && VERSION.test(p.version) && !p.elsewhere) changes.push({ pr, dir, ecosystem: p.ecosystem, name: p.name, version: plain(p.version), from: p.from });
      }
    }
    if (changes.length) return { changes };
    return {
      changes,
      why: locks
        ? "levi could not tell which package it updates"
        : `it changes no lockfile levi can read (${files
            .slice(0, 2)
            .join(", ")
            .replace(/[^\w./, -]/g, "?")})`,
    };
  } catch (e) {
    return { changes: [], why: `it could not be read: ${firstLine(e)}` };
  } finally {
    await git(root, ["update-ref", "-d", ref]).catch(() => {});
  }
}

export interface Update {
  candidate: Candidate;
  severity?: Severity;
  alerts: Alert[];
  prs: number[];
}

const firstLine = (e: unknown) => (e as Error).message.split("\n")[0]!.slice(0, 300);

/** The versions locked in one directory. */
function lockedIn(root: string, dir: string): LockedPackage[] {
  const out: LockedPackage[] = [];
  for (const f of visibleFiles(root) ?? []) {
    if (path.posix.dirname(f) !== dir || lockKind(f) !== "read" || !existsSync(path.join(root, f))) continue;
    out.push(...readLockAt(root, f));
  }
  return out;
}
function readLockAt(root: string, f: string): LockedPackage[] {
  return lockedPackages(f, readFileSync(confine(root, f), "utf8"));
}

/** One update per package and directory: the lowest version that no open alert is about. */
export function planUpdates(root: string, alerts: Alert[], changes: PrChange[]): { updates: Update[]; manual: string[] } {
  const { usable, manual } = sortAlerts(alerts);
  const groups = new Map<string, { dir: string; eco: EcosystemId; name: string; alerts: Array<Alert & { eco: EcosystemId }>; changes: PrChange[] }>();
  const group = (eco: EcosystemId, name: string, dir: string) => {
    const k = `${dir}|${idOf(eco, name)}`;
    if (!groups.has(k)) groups.set(k, { dir, eco, name, alerts: [], changes: [] });
    return groups.get(k)!;
  };
  for (const a of usable) group(a.eco, a.name, path.posix.dirname(a.manifest)).alerts.push(a);
  for (const c of changes) group(c.ecosystem, c.name, c.dir).changes.push(c);

  const updates: Update[] = [];
  for (const g of groups.values()) {
    const where = `${g.name}${g.dir === "." ? "" : ` (${g.dir})`}`;
    const type = purlType(g.eco);
    let locked: string[];
    try {
      confine(root, g.dir);
      locked = [
        ...new Set(
          lockedIn(root, g.dir)
            .filter((p) => idOf(p.ecosystem, p.name) === idOf(g.eco, g.name))
            .map((p) => plain(p.version)),
        ),
      ].sort(compareVersions);
    } catch (e) {
      manual.push(`${where}: ${firstLine(e)}`);
      continue;
    }
    const ranges = g.alerts.map((a) => ({ a, r: rangeOf(a.range) }));
    // A range or version that cannot be read counts as "affected".
    const hit = (v: string, r: Range | null) => r === null || satisfies(type, v, r) !== false;
    const live = ranges.filter((x) => !locked.length || locked.some((v) => hit(v, x.r)));
    // Behind the code: the version it starts from is gone, or the one it asks for is already there.
    const open = g.changes.filter((c) => !locked.length || (!locked.includes(c.version) && (c.from && locked.includes(plain(c.from)) ? true : compareVersions(c.version, locked.at(-1)!) > 0)));
    const wanted = open.map((c) => c.version);
    if (!live.length && !wanted.length) continue; // done since: the alert or the pull request is behind the code
    const affected = locked.filter((v) => live.some((x) => hit(v, x.r)));
    const from = affected.at(-1) ?? open.map((c) => c.from && plain(c.from)).find((v) => v && locked.includes(v)) ?? locked.at(-1);
    const clean = (v: string) => (!from || compareVersions(v, from) > 0) && ranges.every((x) => !x.r || satisfies(type, v, x.r) === false);
    const fixed = [...new Set((live.length ? ranges : []).map((x) => plain(x.a.fixed!)))].sort(compareVersions).find(clean);
    const asked = [...new Set(wanted)].sort(compareVersions).filter(clean).at(-1);
    const version = !fixed ? asked : !asked || compareVersions(fixed, asked) >= 0 ? fixed : asked;
    if (!version) {
      manual.push(`${where}: no version fixes all of ${live.map((x) => x.a.id).join(", ") || "its alerts"}`);
      continue;
    }
    const severity = live.map((x) => x.a.severity).sort((a, b) => severityRank(b) - severityRank(a))[0];
    updates.push({
      candidate: { ecosystem: g.eco, name: g.name, version, from, dir: g.dir, reason: live.length ? "vulnerability" : "outdated", fixesSevere: severity === "critical" || severity === "high" },
      severity,
      alerts: live.map((x) => x.a),
      prs: [...new Set(open.filter((c) => compareVersions(c.version, version) <= 0).map((c) => c.pr))],
    });
  }
  const rank = (u: Update) => (u.severity ? severityRank(u.severity) : 0);
  return { updates: updates.sort((a, b) => rank(b) - rank(a)), manual };
}

function rangeOf(text: string): Range | null {
  try {
    return parseRange(text);
  } catch {
    return null;
  }
}

/** Versions of the package that are still locked and that an alert is about, after the update. */
export function stillThere(root: string, u: Update): string[] {
  const type = purlType(u.candidate.ecosystem);
  const mine = lockedIn(root, u.candidate.dir ?? ".").filter((p) => idOf(p.ecosystem, p.name) === idOf(u.candidate.ecosystem, u.candidate.name));
  return [...new Set(mine.map((p) => plain(p.version)))].filter((v) => u.alerts.some((a) => ((r) => r === null || satisfies(type, v, r) !== false)(rangeOf(a.range))));
}
