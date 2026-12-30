import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { ECOSYSTEMS } from "../deps/ecosystems.js";
import { inventory, lockedList } from "../deps/inventory.js";
import { isRange, parseRange, type Range, satisfies } from "../deps/ranges.js";
import { diffLists, type Listed, parsePurl, readSbom, sameName, sameVersion } from "../deps/sbom.js";
import { bold, dim, green, log, red } from "../util/log.js";

export interface Query {
  text: string;
  type?: string;
  name: string;
  version?: string;
  range?: Range;
}

/** Ecosystems levi can search but not gate. */
const MORE_TYPES = ["pub", "hex", "cocoapods", "swift"];

/**
 * "lodash", "lodash@4.17.20", "lodash@>=4 <4.17.21", "npm:lodash", "@scope/*" or a purl. A name without an ecosystem is
 * looked for in all of them: an incident report does not always say which.
 */
export function parseQuery(text: string): Query {
  const t = text.trim();
  if (t.startsWith("pkg:")) {
    const p = parsePurl(t);
    if (!p) throw new Error(`not a package URL: ${t}`);
    return { text: t, ...p };
  }
  const eco = /^([a-z]+):(.+)$/.exec(t);
  const type = eco && (Object.values(ECOSYSTEMS).find((e) => e.id === eco[1] || e.purl === eco[1])?.purl ?? MORE_TYPES.find((x) => x === eco[1]) ?? null);
  // "group:artifact" is Maven's own way to write a name.
  const rest = type ? eco[2]! : t;
  const at = rest.indexOf("@", 1);
  const name = at > 0 ? rest.slice(0, at) : rest;
  const version = at > 0 ? rest.slice(at + 1).replace(/^=+(?!.*[\s,|<>])/, "") : undefined;
  if (!name || /\s/.test(name) || version?.trim() === "") throw new Error(`cannot read "${text}": use a name, name@version, name@range, ecosystem:name or a purl`);
  const base = { text: t, ...(type ? { type } : {}), name };
  if (!version) return base;
  try {
    if (isRange(version)) return { ...base, range: parseRange(version) };
  } catch (e) {
    throw new Error(`"${text}": ${(e as Error).message}`, { cause: e });
  }
  if (/\s/.test(version)) throw new Error(`cannot read "${text}": "${version}" is neither a version nor a range`);
  return { ...base, version };
}

/** Null: the package is there, but its version cannot be compared with the range. */
export function matches(q: Query, p: Listed): boolean | null {
  if (q.type && q.type !== p.type) return false;
  const [want, have] = [sameName(p.type, q.name), sameName(p.type, p.name)];
  if (want.endsWith("*") ? !have.startsWith(want.slice(0, -1)) : want !== have) return false;
  if (q.range) return satisfies(p.type, p.version, q.range);
  return !q.version || sameVersion(p.type, q.version) === sameVersion(p.type, p.version);
}

/**
 * One indicator per line; "#" starts a comment. Also takes a CSV: only its first column is read. A
 * range may contain a comma itself: "a@>=1,<2".
 */
export const readQueries = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => {
      const line = l.replace(/(^|\s)#.*$/, "").trim();
      const quoted = /^"([^"]*)"/.exec(line)?.[1];
      return (quoted ?? /^[^,[(]*(?:[[(][^\])]*[\])](?:,(?=[[(]))?)*(?:,(?=\s*[<>=!~^])[^,]*)*/.exec(line)![0]).trim();
    })
    .filter(Boolean);

export interface SearchOptions {
  file?: string;
  repo?: string[];
  json?: boolean;
}

/** `levi deps search`: exit code 2 when something was found, 1 when a "no" would not be certain, else 0. */
export async function depsSearch(root: string, words: string[], o: SearchOptions): Promise<number> {
  const queries = [...words, ...(o.file ? readQueries(readFileSync(path.resolve(root, o.file), "utf8")) : [])].map(parseQuery);
  if (!queries.length) throw new Error("name at least one package, or give a list with --file");
  const roots = [root, ...(o.repo ?? []).map((r) => path.resolve(root, r))];
  const hits: Array<{ query: string; package: string; type: string; version: string; repo: string; file: string }> = [];
  const gaps: Array<{ repo: string; file: string; why: string }> = [];
  let looked = 0;
  for (const r of new Set(roots)) {
    if (!existsSync(r) || !statSync(r).isDirectory()) throw new Error(`${r} is not a directory`);
    const inv = inventory(r, { sboms: true });
    looked += inv.sources.length;
    gaps.push(...inv.gaps.map((g) => ({ repo: r, ...g })));
    for (const s of inv.sources)
      for (const p of s.packages)
        for (const q of queries) {
          const m = matches(q, p);
          if (m) hits.push({ query: q.text, package: p.name, type: p.type, version: p.version, repo: r, file: s.file });
          else if (m === null) gaps.push({ repo: r, file: s.file, why: `${p.type}:${p.name}@${p.version} is there, but its version cannot be compared with "${q.text}"` });
        }
  }
  const code = hits.length ? 2 : gaps.length || !looked ? 1 : 0;
  if (o.json) {
    console.log(JSON.stringify({ searched: looked, hits, gaps }, null, 2));
    return code;
  }
  const where = (x: { repo: string; file: string }) => (roots.length > 1 ? path.join(path.basename(x.repo), x.file) : x.file);
  for (const h of hits) log.info(`${red("found")}  ${h.type}:${h.package}@${h.version}  ${dim(where(h))}`);
  const missing = queries.filter((q) => !hits.some((h) => h.query === q.text));
  if (missing.length)
    log.info(
      `${green("not found")}  ${missing
        .slice(0, 20)
        .map((q) => q.text)
        .join(", ")}${missing.length > 20 ? ` and ${missing.length - 20} more` : ""}`,
    );
  log.info(dim(`looked in ${looked} lockfile(s) and SBOM(s)`));
  if (!looked) log.warn("no lockfile or SBOM found, so there was nothing to search");
  for (const g of gaps) log.warn(`${g.why.includes("cannot be compared") ? "not certain" : "not searched"}: ${where(g)} (${g.why})`);
  return code;
}

/** `levi deps sbom <old> [new]`: compare two SBOMs, or one with the lockfiles. Exit code 2 when they differ. */
export async function depsSbom(root: string, oldFile: string, newFile: string | undefined, o: { json?: boolean }): Promise<number> {
  const read = (f: string) => {
    try {
      return readSbom(readFileSync(path.resolve(root, f), "utf8"));
    } catch (e) {
      throw new Error(`${f}: ${(e as Error).message}`, { cause: e });
    }
  };
  const before = read(oldFile);
  let gaps: Array<{ file: string; why: string }> = [];
  let oldList = before.packages;
  let after: Listed[];
  if (newFile) after = read(newFile).packages;
  else {
    const inv = inventory(root);
    after = lockedList(inv);
    gaps = inv.gaps;
    // Operating system packages and actions are in no lockfile, so their absence says nothing.
    const types = new Set(Object.values(ECOSYSTEMS).map((e) => e.purl));
    oldList = oldList.filter((p) => types.has(p.type));
  }
  const d = diffLists(oldList, after);
  const n = d.added.length + d.removed.length + d.changed.length;
  if (o.json) console.log(JSON.stringify({ old: oldFile, new: newFile ?? "lockfiles", ...d, gaps }, null, 2));
  else {
    for (const p of d.added) log.info(`${green("+")} ${p.type}:${p.name}@${p.version}`);
    for (const p of d.removed) log.info(`${red("-")} ${p.type}:${p.name}@${p.version}`);
    for (const c of d.changed) log.info(`~ ${c.type}:${c.name} ${c.from.join(", ")} → ${c.to.join(", ")}`);
    log.info(bold(n ? `\nadded ${d.added.length} · removed ${d.removed.length} · changed ${d.changed.length}` : `no differences (${after.length} packages)`));
    if (!newFile && d.added.length) log.info(dim("Packages missing from the SBOM may be development dependencies: many tools, trivy included, leave those out."));
    for (const g of gaps) log.warn(`not compared: ${g.file} (${g.why})`);
  }
  return n ? 2 : gaps.length ? 1 : 0;
}
