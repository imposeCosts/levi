import { existsSync, lstatSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { inventory } from "../deps/inventory.js";
import { lockedPackages, lockKind } from "../deps/lock-sources.js";
import { ADVISORY_ID, type Advisory, advisory, affects, fixedVersions, isMalware } from "../deps/osv.js";
import { type Listed, purlType } from "../deps/sbom.js";
import { run } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";
import { bold, dim, green, log, plain, red } from "../util/log.js";
import { matches, parseQuery } from "./deps-search.js";

export interface IncidentOptions {
  repo?: string[];
  json?: boolean;
}

interface Place {
  repo: string;
  file: string;
  package: string;
  type: string;
  version: string;
  /** In the lockfile as it is now. */
  now: boolean;
  /** Commits on this branch: when it came and, if it did, when it went. */
  since?: { commit: string; at: string };
  until?: { commit: string; at: string };
  /** What the lockfile named just before. */
  before?: string[];
  /** The history is longer than levi looked, so it may have been there earlier. */
  cut?: boolean;
}

/** Commits looked at per lockfile. */
const MAX_COMMITS = 200;

/** Install commands: whatever starts with a package's code can read what the job was given. */
const INSTALLS =
  /\b(?:npm (?:ci|i|install)|pnpm (?:i|install)|yarn(?: install)?|bun install|pip3? install|uv (?:sync|pip)|poetry install|cargo (?:build|test|install)|bundle install|composer install|go (?:build|test)|mvn|gradlew?|dotnet (?:build|restore))\b|actions\/setup-|npx |pnpm |npm run/;

/** Names of secrets in workflows that install packages. Names only: values are not in the repository. */
export function reachableSecrets(root: string): Array<{ file: string; names: string[] }> {
  return (visibleFiles(root) ?? [])
    .filter((f) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(f))
    .flatMap((file) => {
      if (!lstatSync(path.join(root, file), { throwIfNoEntry: false })?.isFile()) return [];
      const text = readFileSync(path.join(root, file), "utf8").replace(/^\s*#.*$/gm, "");
      if (!INSTALLS.test(text)) return [];
      const names = new Set([...text.matchAll(/\bsecrets\.([A-Za-z_]\w*)|\bsecrets\[\s*['"]([A-Za-z_]\w*)['"]/g)].map((m) => m[1] ?? m[2]!));
      if (/\bsecrets:\s*inherit\b|toJSON\(\s*secrets\s*\)/i.test(text)) names.add("(all of them)");
      if (/\bid-token:\s*write/.test(text)) names.add("(a cloud or publishing login, through id-token)");
      return names.size ? [{ file, names: [...names] }] : [];
    });
}

async function history(root: string, file: string, hit: (p: Listed) => boolean): Promise<{ places: Place[]; cut: boolean }> {
  const git = (args: string[]) => run("git", args, { cwd: root, timeoutMs: 60_000, quiet: true });
  const r = await git(["log", "--first-parent", `--max-count=${MAX_COMMITS + 1}`, "--format=%H %cI", "--", `:(literal)${file}`]);
  if (r.exitCode !== 0) return { places: [], cut: true };
  const all = r.stdout
    .split("\n")
    .filter(Boolean)
    .map((l) => ({ commit: l.slice(0, 40), at: l.slice(41) }));
  const shallow = existsSync(path.join(root, ".git", "shallow"));
  const cut = shallow || all.length > MAX_COMMITS;
  const open = new Map<string, Place>();
  const done: Place[] = [];
  let before: Listed[] = [];
  let first = true;
  for (const c of all.slice(0, MAX_COMMITS).reverse()) {
    const blob = await git(["cat-file", "blob", `${c.commit}:./${file}`]);
    let now: Listed[] = [];
    if (blob.exitCode === 0) {
      try {
        now = lockedPackages(file, blob.stdout).map((p) => ({ type: purlType(p.ecosystem), name: p.name, version: p.version }));
      } catch {
        continue; // a broken state in between says nothing
      }
    }
    const found = new Map(now.filter(hit).map((p) => [`${p.type}:${p.name}@${p.version}`, p]));
    for (const [k, place] of open) {
      if (found.has(k)) continue;
      done.push({ ...place, now: false, until: c });
      open.delete(k);
    }
    for (const [k, p] of found) {
      if (open.has(k)) continue;
      const older = [...new Set(before.filter((x) => x.type === p.type && x.name === p.name && !hit(x)).map((x) => x.version))];
      open.set(k, { repo: root, file, package: p.name, type: p.type, version: p.version, now: true, since: c, ...(older.length ? { before: older } : {}), ...(first && cut ? { cut: true } : {}) });
    }
    before = now;
    first = false;
  }
  return { places: [...done, ...open.values()], cut };
}

/**
 * `levi incident`: a package turned out to be bad. Is or was it here, since when, what could it read,
 * and what to do. Exit code 2 when it is or was here, 1 when a "no" would not be certain, else 0.
 */
export async function incident(root: string, what: string, o: IncidentOptions = {}): Promise<number> {
  const adv: Advisory | null = ADVISORY_ID.test(what) ? await advisory(what) : null;
  if (adv && !adv.affected.some((a) => a.package)) throw new Error(`${adv.id} names no package: use the package's name instead`);
  const query = adv ? null : parseQuery(what);
  const judge = (p: Listed): boolean | null => (adv ? affects(adv, p) : matches(query!, p));

  const roots = [...new Set([root, ...(o.repo ?? []).map((r) => path.resolve(root, r))])];
  const places: Place[] = [];
  const gaps: string[] = [];
  let looked = 0;
  for (const r of roots) {
    if (!existsSync(r) || !statSync(r).isDirectory()) throw new Error(`${r} is not a directory`);
    const tag = roots.length > 1 ? `${path.basename(r)}/` : "";
    const inv = inventory(r);
    looked += inv.sources.length;
    gaps.push(...inv.gaps.map((g) => `${tag}${g.file}: ${g.why}`));
    // A lockfile that was deleted since may still have named it.
    const gone = await run("git", ["log", "--first-parent", "--max-count=500", "--diff-filter=D", "--name-only", "--format=", "--relative", "-z"], { cwd: r, timeoutMs: 60_000, quiet: true });
    const files = new Set([
      ...inv.sources.map((s) => s.file),
      ...(gone.exitCode === 0
        ? gone.stdout
            .split("\0")
            .map((f) => f.trim())
            .filter((f) => f && lockKind(f) === "read")
        : []),
    ]);
    for (const file of files) {
      const here = inv.sources.find((s) => s.file === file)?.packages ?? [];
      for (const p of here) if (judge(p) === null) gaps.push(`${tag}${file}: ${p.name}@${p.version} is there, but its version cannot be compared`);
      const h = lockKind(file) === "read" ? await history(r, file, (p) => judge(p) === true) : { places: [], cut: true };
      if (h.cut) gaps.push(`${tag}${file}: its history was not read in full`);
      const hits = here.filter((p) => judge(p) === true);
      const current = (p: Place) => hits.some((x) => x.type === p.type && x.name === p.package && x.version === p.version);
      places.push(...h.places.map((p) => ({ ...p, now: current(p) })));
      // Not committed yet, or not in git.
      for (const p of hits)
        if (!h.places.some((x) => x.now && x.package === p.name && x.version === p.version)) places.push({ repo: r, file, package: p.name, type: p.type, version: p.version, now: true });
    }
  }
  const affected = [...new Set(places.map((p) => p.repo))];
  const secrets = affected.map((r) => ({ repo: r, workflows: reachableSecrets(r) }));
  const fixed = adv ? [...new Set(places.flatMap((p) => fixedVersions(adv, { type: p.type, name: p.package })))] : [];
  const malware = adv ? isMalware(adv) : undefined;
  const code = places.length ? 2 : gaps.length || !looked ? 1 : 0;
  if (o.json) {
    console.log(JSON.stringify({ ...(adv ? { advisory: { id: adv.id, summary: adv.summary, published: adv.published, malware } } : { query: what }), places, secrets, fixed, gaps }, null, 2));
    return code;
  }

  if (adv) log.info(`${bold(adv.id)}  ${plain(adv.summary, 200)}${malware ? red("  (malware)") : ""}\n`);
  const day = (s: string) => s.slice(0, 10);
  for (const p of places) {
    const when = !p.since
      ? "not committed yet"
      : `${p.cut ? "since before" : "since"} ${day(p.since.at)} (${p.since.commit.slice(0, 10)})${p.until && !p.now ? ` until ${day(p.until.at)} (${p.until.commit.slice(0, 10)})` : ""}`;
    log.info(`${p.now ? red("here now") : "was here"}  ${p.type}:${plain(p.package, 120)}@${plain(p.version, 60)}  ${dim(`${roots.length > 1 ? `${path.basename(p.repo)}/` : ""}${p.file}`)}  ${when}`);
  }
  if (!places.length) log.info(gaps.length || !looked ? "not found in what could be searched" : `${green("not found")}, now or in the history of ${looked} lockfile(s)`);
  for (const g of [...new Set(gaps)].slice(0, 20)) log.warn(`not certain: ${plain(g, 200)}`);
  if (!places.length) return code;

  const steps: string[] = [];
  const now = places.filter((p) => p.now);
  if (now.length) {
    const back = [...new Set(now.flatMap((p) => p.before ?? []))];
    steps.push(
      fixed.length
        ? `Go to a version with the fix: ${fixed.slice(0, 5).join(", ")}. Check it first: levi deps check ${toCheck(now[0]!, fixed[0]!)}`
        : back.length
          ? `Go back to ${back.slice(0, 3).join(" or ")}, the version you had before, or remove the package. Check it first: levi deps check ${toCheck(now[0]!, back[0]!)}`
          : "Remove the package, or pin a version that is not affected.",
    );
  }
  if (malware !== false) {
    steps.push("Take every computer and runner that installed it since then as read by the attacker. Disconnect it before you clean up: some malware reacts when a key stops working.");
    for (const s of secrets)
      for (const w of s.workflows)
        steps.push(`Replace these CI secrets, which ${roots.length > 1 ? `${path.basename(s.repo)}/` : ""}${w.file} gives to a job that installs packages: ${w.names.join(", ")}`);
    steps.push("On computers where somebody installed it, replace the logins kept there: npm and PyPI tokens, git and SSH keys, cloud logins, keys in .env files.");
    steps.push("Delete node_modules, virtual environments, package caches and build outputs from that time, and build again.");
    steps.push("Look for versions of your own packages that you did not publish, and for new workflows, deploy keys and tokens in your repositories.");
  }
  log.info(bold("\nWhat to do"));
  steps.forEach((s, i) => log.info(`${i + 1}. ${s}`));
  if (malware === undefined) log.info(dim("\nIf it is only a vulnerability and no malware, updating is enough. Give the advisory's id instead of a name, and levi can tell which it is."));
  return code;
}

const toCheck = (p: Place, version: string) => `pkg:${p.type}/${p.package.replace(/^@/, "%40")}@${version}`;
