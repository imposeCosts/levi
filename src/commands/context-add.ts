import { existsSync, lstatSync, readdirSync } from "node:fs";
import path from "node:path";
import type { Backend } from "../agents/backend.js";
import { extractJson } from "../agents/parse.js";
import { threatUpdatePrompt, threatUpdateSystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import { type BackendName, type Config, type PriorReport, type PriorReports, ReportKind, Threat, ThreatModel } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { writeContextPack } from "../context/pack.js";
import { renderThreatModel } from "../report/threat-model-md.js";
import { factsDigest, ingestReport, isLink, priorFindingsDigest, READABLE } from "../reports/ingest.js";
import { agentBadge, agentTarget } from "../util/agent-ui.js";
import { canAsk } from "../util/ask.js";
import { bold, dim, log } from "../util/log.js";
import { oneLine } from "../report/plain.js";

/**
 * Documents and reports that enrich what levi knows about a project: `levi context add`, and
 * `levi init --report`. Only what an agent extracts is kept, by default out of git.
 */

const MAX_FILES = 50;

export interface Source {
  kind?: ReportKind;
  source: string;
}

/** "[kind:]path-or-link". "doc:" is short for "document:". */
export function parseSource(arg: string): Source {
  const m = /^([a-z-]+):(.+)$/.exec(arg);
  if (m && !/^https?$/.test(m[1]!)) {
    const k = ReportKind.safeParse(m[1] === "doc" ? "document" : m[1]);
    if (!k.success) throw new Error(`${arg}: unknown kind "${m[1]}" (${ReportKind.options.join(", ")})`);
    return { kind: k.data, source: m[2]! };
  }
  return { source: arg };
}

/** A folder stands for the documents in it. Hidden files, links and types levi cannot read are left out. */
export function expandSource(s: Source): Source[] {
  if (isLink(s.source)) return [s];
  const top = path.resolve(s.source);
  if (!existsSync(top) || !lstatSync(top).isDirectory()) return [s];
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (e.name.startsWith(".") || e.name === "node_modules") continue;
      if (e.isDirectory()) walk(path.join(dir, e.name));
      else if (e.isFile() && READABLE.test(e.name)) files.push(path.join(dir, e.name));
      if (files.length > MAX_FILES) throw new Error(`${s.source}: more than ${MAX_FILES} documents. Name the ones that matter`);
    }
  };
  walk(top);
  if (!files.length) throw new Error(`${s.source}: no documents in this folder that levi can read`);
  return files.map((source) => ({ kind: s.kind, source }));
}

/** Only these are read without an agent. */
export const needsAgent = (s: Source) => !isLink(s.source) && !/\.(sarif|csv)$/i.test(s.source);

type ReadWith = (t: { system: string; prompt: string }) => Promise<{ text: string }>;

/** Reads each source into `known`. Returns what was new. */
export async function readSources(queue: Source[], known: PriorReports, agent?: ReadWith): Promise<PriorReport[]> {
  const seen = new Set(known.reports.map((r) => r.sha256 ?? r.source));
  let next = known.reports.reduce((n, r) => Math.max(n, Number(r.id.slice(1)) || 0), 0);
  const added: PriorReport[] = [];
  for (const q of queue) {
    try {
      log.step(`reading ${q.source}`);
      const { report, note } = await ingestReport(q.source, { kind: q.kind, agent, id: `R${next + 1}` });
      const id = report.sha256 ?? report.source;
      if (seen.has(id)) {
        log.info("  already recorded, skipped");
        continue;
      }
      if (needsAgent(q) && report.extraction === "none") {
        // Kept, it would count as read, and the next try would skip it.
        log.warn(`  ${note ?? "nothing could be read from it"}. Not kept: add it again`);
        continue;
      }
      next++;
      seen.add(id);
      known.reports.push(report);
      added.push(report);
      const open = report.findings.filter((f) => f.status !== "fixed" && f.status !== "accepted").length;
      log.ok(
        `${report.id} ${report.kind}${report.vendor ? ` from ${oneLine(report.vendor, 60)}` : ""}: ${report.findings.length} findings (${open} not marked fixed)${report.facts.length ? `, ${report.facts.length} facts about the system` : ""} [${report.extraction}]`,
      );
      if (note) log.warn(`  ${note}`);
    } catch (e) {
      log.warn(`  ${q.source}: ${(e as Error).message}`);
    }
  }
  return added;
}

const KEEP_THREATS = 15;

/**
 * Merges an agent's additions. Code decides: nothing that is in the threat model changes or goes
 * away, except that evidence is added to a threat.
 */
export function mergeAdditions(tm: ThreatModel, raw: unknown): { tm: ThreatModel; threats: string[]; other: number } {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
  const out = structuredClone(tm);
  const same = (s: string) => s.toLowerCase().replace(/\W+/g, " ").trim();
  let id = [...tm.threats.map((t) => t.id), ...tm.deprioritized.map((d) => /^T\d+/.exec(d.threat)?.[0] ?? "T0")].reduce((n, t) => Math.max(n, Number(t.slice(1)) || 0), 0);
  const have = new Set([...tm.threats.map((t) => same(t.threat)), ...tm.deprioritized.map((d) => same(d.threat.replace(/^T\d+\s*/, "")))]);
  const threats: string[] = [];
  let other = 0;
  for (const x of list(r.threats)) {
    if (threats.length >= KEEP_THREATS) break;
    const t = Threat.safeParse({ ...(x as object), id: `T${id + 1}` });
    if (!t.success || have.has(same(t.data.threat))) continue;
    // A document is no proof that something is under control.
    if (t.data.status === "mitigated" || t.data.status === "risk_accepted") t.data.status = "partially_mitigated";
    id++;
    have.add(same(t.data.threat));
    out.threats.push(t.data);
    threats.push(`${t.data.id} ${t.data.threat}`);
  }
  for (const x of list(r.covers)) {
    const c = x as { threatId?: unknown; evidence?: unknown } | null;
    const t = tm.threats.some((k) => k.id === c?.threatId) ? out.threats.find((k) => k.id === c?.threatId) : undefined;
    for (const e of list(c?.evidence)) {
      if (t && typeof e === "string" && e.length <= 200 && !t.evidence.includes(e)) {
        t.evidence.push(e);
        other++;
      }
    }
  }
  const add = <T extends { name: string }>(to: T[], items: unknown[], parse: (v: unknown) => T | null) => {
    for (const v of items.slice(0, 20)) {
      const p = parse(v);
      if (p && !to.some((k) => same(k.name) === same(p.name))) {
        to.push(p);
        other++;
      }
    }
  };
  const [asset, entry] = [ThreatModel.shape.assets.unwrap().element, ThreatModel.shape.entryPoints.unwrap().element];
  add(out.assets, list(r.assets), (v) => asset.safeParse(v).data ?? null);
  add(out.entryPoints, list(r.entryPoints), (v) => entry.safeParse(v).data ?? null);
  for (const q of list(r.openQuestions).slice(0, 10)) {
    if (typeof q === "string" && q.trim() && !out.openQuestions.some((k) => same(k) === same(q))) {
      out.openQuestions.push(q.trim().slice(0, 300));
      other++;
    }
  }
  return { tm: out, threats, other };
}

async function updateThreatModel(state: ProjectState, tm: ThreatModel, added: PriorReport[], backend: Backend): Promise<ThreatModel | null> {
  log.step(`adding what is new to the threat model with ${agentBadge(backend.name)}`);
  const { text } = await backend.run({
    role: "threat-model",
    system: threatUpdateSystem(),
    prompt: threatUpdatePrompt(tm, priorFindingsDigest(added), factsDigest(added, 80)),
    ctx: { root: state.root, cfg: state.config(), depPolicy: state.depPolicy(), workDir: state.workDir },
    stateRoot: state.root,
    label: "update the threat model",
  });
  const m = mergeAdditions(tm, extractJson(text));
  if (!m.threats.length && !m.other) {
    log.ok("the threat model covers this already");
    return null;
  }
  for (const t of m.threats) log.info(`  + ${oneLine(t, 160)}`);
  log.ok(`${m.threats.length} threat${m.threats.length === 1 ? "" : "s"} and ${m.other} other detail${m.other === 1 ? "" : "s"} added; nothing that was there was changed`);
  return m.tm;
}

/** Where the text of a document goes, in words. */
export function destination(name: BackendName, cfg: Config): string {
  const t = agentTarget(name, cfg);
  return t.local ? "stays on this machine" : name === "opencode" ? `goes to ${t.where}, as set in opencode` : `goes to ${t.where}`;
}

/** Who reads the documents that levi cannot parse itself. Says where the text goes, and asks at a terminal; null: no. */
export async function documentReader(state: ProjectState, queue: Source[], override?: BackendName): Promise<{ backend?: Backend; agent?: ReadWith } | null> {
  const cfg = state.config();
  const n = queue.filter(needsAgent).length;
  if (!n) return {};
  const b = await backendFor("threat-model", cfg, { override });
  const what = `the text of ${n} document${n === 1 ? "" : "s"} ${destination(b.name, cfg)}`;
  if (canAsk()) {
    const { confirm } = await import("@inquirer/prompts");
    if (!(await confirm({ message: `${b.name} reads what you add: ${what}. Go on?`, default: true }))) return null;
  } else log.info(`${agentBadge(b.name)} reads what you add: ${what}`);
  return {
    backend: b,
    agent: (t) => b.run({ role: "threat-model", ...t, ctx: { root: state.root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir }, stateRoot: state.root, label: "read a document" }),
  };
}

export async function contextAdd(root: string, args: string[], o: { backend?: BackendName; update?: boolean }): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` first (`levi init --report <file>` reads documents right away)");
  const cfg = state.config();
  const queue = args.map(parseSource).flatMap(expandSource);
  const known = state.priorReports();
  const reader = await documentReader(state, queue, o.backend);
  if (!reader) return 1;
  const { backend, agent } = reader;
  const added = await readSources(queue, known, agent);
  if (!added.length) {
    log.warn("nothing was added");
    return 1;
  }
  const file = state.savePriorReports(known, cfg.reports.store);
  log.ok(`saved ${path.relative(root, file)}${cfg.reports.store === "local" ? " (not in git)" : " (in git: everybody who can read the repository can read it)"}`);

  const tm = state.threatModel();
  if (!tm) log.info("there is no threat model yet: `levi init` drafts one with these sources");
  else if (o.update === false) log.info("the threat model was not updated (--no-update)");
  else if (added.some((r) => r.findings.length || r.facts.length)) {
    try {
      const next = await updateThreatModel(state, tm, added, backend ?? (await backendFor("threat-model", cfg, { override: o.backend })));
      if (next) {
        state.saveThreatModel(next);
        log.info(dim("  .levi/threat-model.yaml is usually in git: read the additions before you commit or publish them"));
      }
    } catch (e) {
      log.warn(`the threat model was not updated: ${(e as Error).message}`);
    }
  }
  await refresh(state, known);
  return 0;
}

async function refresh(state: ProjectState, known: PriorReports): Promise<void> {
  const tm = state.threatModel();
  if (tm) state.writeText("threat-model.md", renderThreatModel(tm, state.project(), { reports: known.reports, detailed: state.config().reports.store === "repo" }));
  await writeContextPack(state.root, { agentsMd: false });
}

export function contextList(root: string, o: { json?: boolean }): number {
  const { reports } = new ProjectState(root).priorReports();
  if (o.json) console.log(JSON.stringify(reports, null, 2));
  else if (!reports.length) console.log("nothing added yet: levi context add <file, folder or link>");
  else {
    for (const r of reports) {
      console.log(
        `${bold(r.id)} ${r.kind}  ${oneLine(r.title || path.basename(r.source), 80)}  ${dim(`${r.findings.length} findings, ${r.facts.length} facts · ${oneLine(r.source, 120)} · ${r.addedAt.slice(0, 10)}`)}`,
      );
      for (const f of r.facts) console.log(dim(`   ${f.topic}: ${oneLine(f.text, 200)}`));
    }
  }
  return 0;
}

export async function contextRemove(root: string, ids: string[]): Promise<number> {
  const state = new ProjectState(root);
  const known = state.priorReports();
  const missing = ids.filter((i) => !known.reports.some((r) => r.id === i));
  if (missing.length) throw new Error(`no such source: ${missing.join(", ")} (\`levi context list\` shows them)`);
  known.reports = known.reports.filter((r) => !ids.includes(r.id));
  state.savePriorReports(known, state.config().reports.store);
  await refresh(state, known);
  log.ok(`removed ${ids.join(", ")}. What was added to the threat model for it stays: edit .levi/threat-model.yaml if it no longer holds`);
  return 0;
}
