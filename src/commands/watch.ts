import { existsSync, statSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { cachedAnswer, saveAnswer } from "../agents/answer-cache.js";
import { inActions, writeStepSummary } from "../ci/github-output.js";
import { inventory, lockedList } from "../deps/inventory.js";
import { ADVISORY_ID, advisoriesFor, advisory, isMalware, osvCovers } from "../deps/osv.js";
import { code } from "../git/pr.js";
import { bold, dim, log, plain, red } from "../util/log.js";
import { mapLimit } from "../util/pool.js";

const Known = z.object({ malware: z.boolean(), summary: z.string() });

/** Advisories do not change sides often: one that is not malware is asked about again after a week. */
const week = () => String(Math.floor(Date.now() / (7 * 864e5)));

async function kind(id: string): Promise<z.infer<typeof Known>> {
  if (id.startsWith("MAL-")) return { malware: true, summary: "" };
  if (!id.startsWith("GHSA-") || !ADVISORY_ID.test(id)) return { malware: false, summary: "" };
  const key = `${id}-${week()}`;
  const known = cachedAnswer("advisories", key, Known);
  if (known) return known;
  const a = await advisory(id);
  const k = { malware: isMalware(a), summary: a.summary };
  saveAnswer("advisories", key, k);
  return k;
}

/**
 * `levi watch`: has a package that you already use been reported as malware since? Meant to run every
 * day; no scanner, no agent. Exit code 3 on malware, 1 when it could not check everything, else 0.
 */
export async function watch(root: string, o: { repo?: string[]; json?: boolean } = {}): Promise<number> {
  const roots = [...new Set([root, ...(o.repo ?? []).map((r) => path.resolve(root, r))])];
  const hits: Array<{ repo: string; file: string; package: string; type: string; version: string; ids: string[] }> = [];
  const gaps: string[] = [];
  /** Worth saying, but nothing that a check tomorrow would do better: these alone do not fail it. */
  const notes: string[] = [];
  let packages = 0;
  let vulnerable = 0;
  let sources = 0;
  for (const r of roots) {
    if (!existsSync(r) || !statSync(r).isDirectory()) throw new Error(`${r} is not a directory`);
    const inv = inventory(r);
    sources += inv.sources.length;
    const tag = roots.length > 1 ? `${path.basename(r)}/` : "";
    for (const g of inv.gaps) (g.why.includes("no lockfile") ? notes : gaps).push(`${tag}${g.file}: ${g.why}`);
    const all = lockedList(inv);
    const list = all.filter(osvCovers);
    if (list.length < all.length) notes.push(`${all.length - list.length} package(s) of a kind osv.dev has no reports on`);
    packages += list.length;
    let ids: string[][];
    try {
      ids = await advisoriesFor(list);
    } catch (e) {
      gaps.push(`${tag || "the lockfiles"}: ${(e as Error).message}`);
      continue;
    }
    vulnerable += ids.filter((x) => x.length).length;
    const malware = new Set<string>();
    await mapLimit([...new Set(ids.flat())], 8, async (id) => {
      try {
        if ((await kind(id)).malware) malware.add(id);
      } catch (e) {
        gaps.push(`${id}: ${(e as Error).message}`);
      }
    });
    list.forEach((p, i) => {
      const bad = ids[i]!.filter((id) => malware.has(id));
      if (!bad.length) return;
      for (const s of inv.sources)
        if (s.packages.some((x) => x.type === p.type && x.name === p.name && x.version === p.version))
          hits.push({ repo: r, file: s.file, package: p.name, type: p.type, version: p.version, ids: bad });
    });
  }
  const exit = hits.length ? 3 : gaps.length || !sources ? 1 : 0;
  const uniqueGaps = [...new Set([...gaps, ...notes])];
  if (o.json) console.log(JSON.stringify({ packages, vulnerable, malware: hits, gaps: uniqueGaps }, null, 2));
  else {
    for (const h of hits) {
      log.error(`${red("malware")}  ${h.type}:${plain(h.package, 120)}@${plain(h.version, 60)}  ${h.ids.join(", ")}  ${dim(`${roots.length > 1 ? `${path.basename(h.repo)}/` : ""}${h.file}`)}`);
      log.info(`         what to do: ${bold(`levi incident ${h.ids[0]}`)}`);
    }
    for (const g of uniqueGaps.slice(0, 20)) log.warn(`not checked: ${plain(g, 200)}`);
    if (!sources) log.warn("no lockfile found, so there was nothing to check");
    else if (!hits.length) log.ok(`no malware reports for the ${packages} package(s) that could be checked${vulnerable ? `; ${vulnerable} have known vulnerabilities, see \`levi scan\`` : ""}`);
  }
  if (inActions()) {
    writeStepSummary(
      [
        `## ${hits.length ? "levi: malware in your packages" : exit ? "levi: the check did not finish" : "levi: no malware reports"}`,
        "",
        ...hits.map((h) => `- ${code(`${h.type}:${h.package}@${h.version}`)} in ${code(h.file)}: ${h.ids.map((i) => code(i)).join(", ")}`),
        ...uniqueGaps.slice(0, 20).map((g) => `- Not checked: ${code(g)}`),
        "",
      ].join("\n"),
    );
  }
  return exit;
}
