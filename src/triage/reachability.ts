import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Backend } from "../agents/backend.js";
import { extractJson } from "../agents/parse.js";
import { reachabilityPrompt, reachabilitySystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import type { BackendName, LedgerEntry } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { scoreFindings } from "./cvss.js";
import type { ProjectState } from "../config/state.js";
import { ADVISORY_ID, advisory } from "../deps/osv.js";
import { isIgnored } from "../util/gitignore.js";
import { log, plain } from "../util/log.js";
import { confine } from "../util/paths.js";
import { mapLimit } from "../util/pool.js";
import { openFindings } from "./ledger.js";

/**
 * Does your code reach a known vulnerability in a dependency? An agent traces it, and code checks that
 * the places it names exist. The answer says where to look first. It never closes a finding, and
 * never changes its severity or status.
 */

/** Packages per scan; the rest follow on the next one. */
const MAX_PACKAGES = 10;

const Answer = z.object({
  results: z.array(
    z.object({
      id: z.string(),
      reachable: z.enum(["yes", "no", "unknown"]),
      path: z.array(z.string()).default([]),
      why: z.string().default(""),
    }),
  ),
});

/** "src/a.ts:12", when that line exists in a file that agents may see. */
export function realPlace(root: string, place: string): string | null {
  const m = /^(.+?):(\d+)(?:[:-]\d+)?$/.exec(place.trim());
  if (!m) return null;
  try {
    const abs = confine(root, m[1]!);
    if (!existsSync(abs) || !statSync(abs).isFile() || statSync(abs).size > 5 * 1024 * 1024) return null;
    const rel = path.relative(confine(root, "."), abs).split(path.sep).join("/");
    if (isIgnored(root, rel) || rel.split("/").includes("node_modules")) return null;
    const line = Number(m[2]);
    return line >= 1 && line <= readFileSync(abs, "utf8").split("\n").length ? `${rel}:${line}` : null;
  } catch {
    return null;
  }
}

const isTodo = (f: LedgerEntry) =>
  f.category === "vulnerable-dependency" &&
  !!f.packageName &&
  severityRank(f.severity) >= severityRank("high") &&
  // For Go a call graph has answered already.
  f.usage?.status !== "called" &&
  f.usage?.status !== "not-called" &&
  f.reachability?.version !== f.packageVersion;

export async function checkReachability(root: string, state: ProjectState, opts: { backend?: BackendName }): Promise<void> {
  const cfg = state.config();
  if (!cfg.triage.reachability) return;
  const ledger = state.ledger();
  const groups = new Map<string, LedgerEntry[]>();
  for (const f of openFindings(ledger).filter(isTodo)) {
    const k = `${f.packageName}@${f.packageVersion}`;
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  if (!groups.size) return;
  let backend: Backend;
  try {
    backend = await backendFor("reachability", cfg, { override: opts.backend });
  } catch (e) {
    if (opts.backend) throw e;
    return; // verification has said that there is no agent
  }
  const todo = [...groups].sort((a, b) => Math.max(...b[1].map((f) => severityRank(f.severity))) - Math.max(...a[1].map((f) => severityRank(f.severity)))).slice(0, MAX_PACKAGES);
  log.step(`tracing whether your code reaches ${todo.length} vulnerable package(s)${groups.size > todo.length ? ` (${groups.size - todo.length} more on the next scan)` : ""}`);
  await mapLimit(todo, 3, async ([name, findings]) => {
    const list = findings.slice(0, 8);
    const details = await Promise.all(
      list.map(async (f) => ({
        id: f.ruleId,
        title: f.title,
        usage: f.usage,
        details: ADVISORY_ID.test(f.ruleId)
          ? await advisory(f.ruleId).then(
              (a) => a.details.slice(0, 3000),
              () => "",
            )
          : "",
      })),
    );
    try {
      const r = await backend.run({
        role: "reachability",
        system: reachabilitySystem(),
        prompt: reachabilityPrompt(name, details),
        ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
        stateRoot: root,
        label: `reach ${name}`,
      });
      const a = Answer.parse(extractJson(r.text));
      for (const f of list) {
        const x = a.results.find((y) => y.id === f.ruleId);
        if (!x) continue;
        const places = x.path.flatMap((p) => realPlace(root, p) ?? []).slice(0, 10);
        // "yes" needs a place that can be looked up.
        const verdict = x.reachable === "yes" ? (places.length ? "reachable" : "unknown") : x.reachable === "no" ? "not-found" : "unknown";
        f.reachability = { verdict, path: places, why: x.why.slice(0, 600), version: f.packageVersion ?? "", at: new Date().toISOString().slice(0, 10) };
        log.info(`  ${verdict.padEnd(10)} ${name} ${f.ruleId}${places.length ? `  ${places.join(" → ")}` : ""}  ${plain(x.why, 160)}`);
      }
    } catch (e) {
      log.warn(`  not traced ${name}: ${(e as Error).message.split("\n")[0]} (retried on the next scan)`);
    }
  });
  // The path can lead through an entry point that the threat model knows.
  scoreFindings(ledger, state.project(), state.threatModel());
  state.saveLedger(ledger);
}

/** Most severe first; within a severity, what your code reaches before what nobody knows, and what no path was found to last; then by CVSS. */
export function workOrder(a: Pick<LedgerEntry, "severity" | "reachability" | "cvss">, b: Pick<LedgerEntry, "severity" | "reachability" | "cvss">): number {
  const rank = (f: Pick<LedgerEntry, "reachability">) => (f.reachability?.verdict === "reachable" ? 0 : f.reachability?.verdict === "not-found" ? 2 : 1);
  return severityRank(b.severity) - severityRank(a.severity) || rank(a) - rank(b) || (b.cvss?.score ?? 0) - (a.cvss?.score ?? 0);
}

export function reachText(f: Pick<LedgerEntry, "reachability">): string | undefined {
  const r = f.reachability;
  return !r || r.verdict === "unknown" ? undefined : r.verdict === "reachable" ? `your code reaches it: ${r.path.at(-1)}` : `no path to it found on ${r.at}`;
}
