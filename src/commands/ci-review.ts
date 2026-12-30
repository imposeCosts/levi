import { z } from "zod";
import type { Backend } from "../agents/backend.js";
import { extractJson } from "../agents/parse.js";
import { pipelinePrompt, pipelineSystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import { type BackendName, DepPolicy, Severity, SEVERITY_ORDER, severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { analyzeCi } from "../detect/cicd.js";
import { runStamp } from "../git/worktree.js";
import type { ToolContext } from "../tools/registry.js";
import { realPlace } from "../triage/reachability.js";
import { visibleFiles } from "../util/gitignore.js";
import { bold, dim, log, plain } from "../util/log.js";

const Answer = z.object({
  looked: z.array(z.string()).default([]),
  findings: z
    .array(
      z.object({
        title: z.string(),
        severity: Severity,
        path: z.array(z.string()).default([]),
        attack: z.string().default(""),
        fix: z.string().default(""),
      }),
    )
    .default([]),
});

/** Actions of the project itself, which workflows call. */
const LOCAL_ACTION = /(^|\/)action\.ya?ml$/;

export interface CiReviewOptions {
  backend?: BackendName;
  minSeverity: Severity;
  json?: boolean;
}

export async function reviewPipelines(root: string, b: Backend, ctx: ToolContext) {
  const report = analyzeCi(root);
  const files = [...new Set([...report.files, ...(visibleFiles(root) ?? []).filter((f) => LOCAL_ACTION.test(f) && !f.split("/").includes("node_modules"))])];
  const res = await b.run({
    role: "pipeline",
    system: pipelineSystem(),
    prompt: pipelinePrompt(
      files,
      report.findings.filter((f) => f.file && files.includes(f.file)).map((f) => `${f.file}:${f.line ?? 1} ${f.title}`),
    ),
    ctx,
    stateRoot: root,
    label: "review CI pipelines",
  });
  const a = Answer.parse(extractJson(res.text));
  // Only what can be looked up: every step of a finding must exist.
  const kept = a.findings.flatMap((f) => {
    const places = f.path.map((p) => realPlace(root, p));
    return places.length && places.every(Boolean) ? [{ ...f, path: places as string[] }] : [];
  });
  return { kept, dropped: a.findings.length - kept.length, unread: files.filter((f) => !a.looked.includes(f)), backend: res.backend };
}

/**
 * `levi ci review`: an agent follows secrets, tokens and outside input through the pipelines and the
 * scripts they start. A report only: nothing goes into the ledger, because no scanner could later say
 * that such a finding is gone. Exit code 2 on findings, 1 when the review did not cover everything.
 */
export async function ciReview(root: string, o: CiReviewOptions): Promise<number> {
  if (!analyzeCi(root).files.length) {
    log.ok("no CI pipelines found");
    return 0;
  }
  const state = new ProjectState(root);
  const cfg = state.config();
  state.ensure();
  const b = await backendFor("pipeline", cfg, { override: o.backend });
  log.step("following secrets and outside input through the pipelines");
  const { kept, dropped, unread, backend } = await reviewPipelines(root, b, { root, cfg, depPolicy: state.exists() ? state.depPolicy() : DepPolicy.parse({}), workDir: state.workDir });
  kept.sort((x, y) => severityRank(y.severity) - severityRank(x.severity));
  const failing = kept.filter((f) => severityRank(f.severity) >= severityRank(o.minSeverity));

  const md = [
    "# CI review",
    "",
    `_Written by an agent (${backend}) on ${new Date().toISOString().slice(0, 10)}. Check each finding before you act on it._`,
    "",
    ...kept.flatMap((f) => [`## ${f.severity}: ${plain(f.title, 200)}`, "", ...f.path.map((p) => `- \`${p.replace(/`/g, "")}\``), "", plain(f.attack, 2000), "", `**Fix:** ${plain(f.fix, 2000)}`, ""]),
    ...(kept.length ? [] : ["No findings.", ""]),
    ...(unread.length ? [`Not read, by the agent's own account: ${unread.map((f) => `\`${f.replace(/`/g, "")}\``).join(", ")}`, ""] : []),
  ].join("\n");
  const file = state.writeReport(`ci-review-${runStamp()}.md`, md);
  if (o.json) console.log(JSON.stringify({ findings: kept, dropped, unread }, null, 2));
  else {
    for (const f of kept) {
      log.warn(`${bold(f.severity)}  ${plain(f.title, 200)}`);
      log.info(dim(`     ${f.path.join(" → ")}`));
      log.info(`     ${plain(f.attack, 400)}`);
      log.info(dim(`     fix: ${plain(f.fix, 400)}`));
    }
  }
  if (dropped) log.warn(`${dropped} finding(s) left out: they name places that do not exist`);
  if (unread.length) log.warn(`not read: ${unread.slice(0, 10).join(", ")}`);
  log.ok(
    `${kept.length ? SEVERITY_ORDER.flatMap((s) => (kept.some((f) => f.severity === s) ? [`${kept.filter((f) => f.severity === s).length} ${s}`] : [])).join(" · ") : "no findings"}; report: ${file}`,
  );
  return failing.length ? 2 : unread.length || dropped ? 1 : 0;
}
