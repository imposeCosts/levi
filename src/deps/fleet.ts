import type { BackendName, Config } from "../config/schema.js";
import type { ProjectState } from "../config/state.js";
import { agentFor, applyDecisions, decide, type DepDecision, printDecision } from "../commands/deps.js";
import { adaptCode } from "../commands/upgrade.js";
import { runSuite, type Suite } from "../fix/run-tests.js";
import { cherryPick, commitCount, commitsSince, createWorktree, diffSince, headOf, removeWorktree, resetTo, type Worktree } from "../git/worktree.js";
import { log } from "../util/log.js";
import { mapLimit } from "../util/pool.js";
import { planUpdates, type PrChange, readPr, type RepoWork, stillThere, type Update } from "./dependabot.js";

/**
 * Dependabot's open work of one repository, on one branch. First every update that passes the gate
 * goes on the branch together: if the tests then pass, no agent has to change code. Only otherwise
 * each update gets a worktree of its own, an agent for each one that breaks something works there,
 * and what holds is put together again.
 */
export interface Target {
  work: RepoWork;
  state: ProjectState;
  /** With the test command you approved, or without one. */
  cfg: Config;
  /** The commit of the remote's default branch. */
  base: string;
  cloned: boolean;
  /** Why the tests cannot run, when known before. */
  untested?: string;
}

export interface FleetOptions {
  backend?: BackendName;
  agent: boolean;
  stamp: string;
  /** A reason to start nothing new. */
  stop: () => string | null;
}

export interface Item {
  update: Update;
  outcome: "done" | "adapted" | "held" | "blocked" | "left-out";
  detail: string;
  decision?: DepDecision;
}

export interface RepoResult {
  repo: string;
  root: string;
  branch?: string;
  base: string;
  commits: number;
  tests: "pass" | "fail" | "not run";
  testNote: string;
  items: Item[];
  manual: string[];
  error?: string;
}

const text = (u: Update) => `${u.candidate.name} ${u.candidate.from ?? "?"} → ${u.candidate.version}`;
const outcomeOf = (d: DepDecision): Item["outcome"] => (d.final === "block" ? "blocked" : "held");
const whyOf = (d: DepDecision) => (d.note ? d.note : [...(d.agent && d.agent.verdict !== "allow" ? d.agent.reasons : []), ...d.gate.reasons, ...d.gate.signals].join("; ") || d.final).slice(0, 400);

export async function fixRepo(t: Target, o: FleetOptions): Promise<RepoResult> {
  const { state, cfg, base, work } = t;
  const root = state.root;
  const res: RepoResult = { repo: work.repo, root, base, commits: 0, tests: "not run", testNote: "", items: [], manual: [...work.manual] };
  const stopped = o.stop();
  if (stopped) return { ...res, error: `not started: ${stopped}` };

  // 1. What to update, read from the code as it is on the default branch.
  const changes: PrChange[] = [];
  for (const p of work.prs) {
    const r = await readPr(root, base, p.number);
    changes.push(...r.changes);
    if (r.why) res.manual.push(`Dependabot's pull request #${p.number}: ${r.why}`);
  }
  const policy = state.depPolicy();
  const agent = o.agent ? await agentFor(root, state, cfg, policy, o.backend) : null;
  if (agent) {
    agent.answers = new Map();
    if (!t.untested)
      agent.note =
        "Whether this project's code still works with the new version is not your question: levi runs the test suite next, and another agent adapts the code if it breaks. Judge only whether the release itself is safe to take. Everything else in your instructions stays as it is.";
  }
  const prefix = `${cfg.output.branchPrefix}dependabot-${o.stamp}`;
  // A place outside the clone would also be outside the sandbox rules for clones.
  const place = t.cloned ? undefined : cfg.fix.worktreeDir;
  const wt = await createWorktree(root, state.workDir, prefix, place, base);
  let keep = false;
  try {
    const plan = planUpdates(wt.path, work.alerts, changes);
    res.manual.push(...plan.manual);
    if (!plan.updates.length) return res;

    // 2. The gate. Coming from Dependabot counts for nothing here.
    log.step(`gating ${plan.updates.length} update(s)`);
    const gated = await mapLimit(plan.updates, 4, async (u) => ({ u, d: await decide(u.candidate, policy, agent) }));
    for (const g of gated) printDecision(g.d);
    const allowed = gated.filter((g) => g.d.final === "allow");
    const out = (u: Update, outcome: Item["outcome"], detail: string, decision?: DepDecision) => res.items.push({ update: u, outcome, detail, decision });
    for (const g of gated) if (g.d.final !== "allow") out(g.u, outcomeOf(g.d), whyOf(g.d), g.d);

    const put = async (where: Worktree, list: typeof allowed) => {
      const copy = list.map((g) => ({ u: g.u, d: { ...g.d } }));
      await applyDecisions(
        where,
        copy.map((g) => g.d),
        policy,
        agent,
        cfg.output.commitDetails,
      );
      return copy;
    };

    // 3. All of them together.
    const all = await put(wt, allowed);
    for (const g of all) if (!g.d.applied) out(g.u, g.d.final === "block" ? "blocked" : "left-out", whyOf(g.d), g.d);
    const applied = all.filter((g) => g.d.applied);
    if (!applied.length) return res;
    keep = true;
    const dirs = [".", ...new Set(applied.map((g) => g.u.candidate.dir ?? "."))];
    const test = (at: string): Promise<Suite> => (t.untested ? Promise.resolve({ ok: null, tail: "", why: t.untested }) : runSuite(at, cfg, dirs));
    const finish = (s: Suite, note = "") => {
      res.tests = s.ok === null ? "not run" : s.ok ? "pass" : "fail";
      res.testNote = note || s.why || "";
    };
    const done = (list: typeof applied, how: (g: (typeof applied)[number]) => Pick<Item, "outcome" | "detail">) => {
      for (const g of list) {
        const left = stillThere(wt.path, g.u);
        const h = how(g);
        out(g.u, h.outcome, left.length ? `${h.detail}${h.detail ? "; " : ""}still locked, because another package asks for it: ${left.join(", ")}` : h.detail, g.d);
      }
    };
    const first = await test(wt.path);
    if (first.ok !== false) {
      finish(first);
      done(applied, () => ({ outcome: "done", detail: "" }));
      return res;
    }

    // 4. Something breaks. If it already did before, nobody can tell what an update broke.
    const spare = async <T>(name: string, fn: (w: Worktree) => Promise<T>): Promise<T> => {
      const w = await createWorktree(root, state.workDir, `${prefix}-${name}`, place, base);
      try {
        return await fn(w);
      } finally {
        await removeWorktree(root, w, true);
      }
    };
    const before = await spare("before", (w) => test(w.path));
    if (before.ok !== true) {
      finish(
        first,
        before.ok === false ? "the tests already fail on the default branch, so levi cannot tell what an update breaks" : `the tests fail, and could not run on the default branch: ${before.why}`,
      );
      done(applied, () => ({ outcome: "done", detail: "" }));
      return res;
    }
    const halt = o.stop();
    if (halt) {
      finish(first, `the tests fail, and levi stopped: ${halt}`);
      done(applied, () => ({ outcome: "done", detail: "" }));
      return res;
    }

    // 5. Each update alone; an agent for each one that breaks something, at the same time.
    log.step(`the tests fail with all ${applied.length} update(s): trying each one alone`);
    const alone = await mapLimit(
      applied.map((g, i) => ({ g, i })),
      8,
      ({ g, i }) =>
        spare(String(i + 1), async (w): Promise<{ g: typeof g; ok: boolean; detail: string; code: string[]; needs?: string }> => {
          const [mine] = await put(w, [{ u: g.u, d: { ...g.d, applied: undefined } }]);
          if (!mine!.d.applied) return { g, ok: false, detail: whyOf(mine!.d), code: [] };
          const bump = await headOf(w.path);
          const s = await test(w.path);
          if (s.ok) return { g, ok: true, detail: "", code: [] };
          if (s.ok === null) return { g, ok: false, detail: `the tests could not run: ${s.why}`, code: [] };
          if (!o.agent) return { g, ok: false, detail: "the tests fail with it; no agent was asked (--no-agent)", code: [] };
          const a = await adaptCode(state, w, text(g.u), await diffSince(w.path, base), s.tail, { backend: o.backend, cfg });
          return { g, ok: a.ok, detail: a.detail, needs: a.needs, code: a.ok ? await commitsSince(w.path, bump) : [] };
        }).catch((e: Error) => ({ g, ok: false, detail: e.message, code: [] as string[], needs: undefined })),
    );
    for (const a of alone) if (!a.ok) out(a.g.u, "left-out", a.detail + (a.needs ? `. Still needed: ${a.needs}` : ""), a.g.d);

    // 6. Together again. Version changes are made anew, so a lockfile is never merged; only code is copied.
    const good = alone.filter((a) => a.ok);
    const add = async (a: (typeof good)[number]): Promise<string | null> => {
      const at = await headOf(wt.path);
      const [mine] = await put(wt, [{ u: a.g.u, d: { ...a.g.d, applied: undefined } }]);
      if (!mine!.d.applied) return whyOf(mine!.d);
      a.g = mine!;
      if (a.code.length && !(await cherryPick(wt.path, a.code))) {
        await resetTo(wt.path, at);
        return "the agent's changes for it conflict with those for another update";
      }
      return null;
    };
    const build = async (each: boolean) => {
      await resetTo(wt.path, base);
      const on: typeof good = [];
      const off: Array<{ a: (typeof good)[number]; why: string }> = [];
      let last: Suite = before;
      for (const a of good) {
        const at = await headOf(wt.path);
        const why = await add(a);
        if (why) {
          off.push({ a, why });
          continue;
        }
        if (each) {
          const s = await test(wt.path);
          if (s.ok !== true) {
            await resetTo(wt.path, at);
            off.push({ a, why: s.ok === null ? `the tests could not run: ${s.why}` : `works alone, but the tests fail together with ${on.map((x) => x.g.u.candidate.name).join(", ")}` });
            continue;
          }
          last = s;
        }
        on.push(a);
      }
      return { on, off, s: each || !on.length ? last : await test(wt.path) };
    };
    let b = await build(false);
    if (b.on.length && b.s.ok === false) {
      log.step("each update works alone, but not all together: adding them one at a time");
      b = await build(true);
    }
    for (const x of b.off) out(x.a.g.u, "left-out", x.why, x.a.g.d);
    if (b.on.length) finish(b.s);
    done(
      b.on.map((a) => a.g),
      (g) => {
        const a = b.on.find((x) => x.g === g)!;
        return a.code.length ? { outcome: "adapted", detail: a.detail + (a.needs ? `. Still needed: ${a.needs}` : "") } : { outcome: "done", detail: "" };
      },
    );
    return res;
  } catch (e) {
    // What is on the branch now was never finished.
    keep = false;
    res.error = (e as Error).message;
    return res;
  } finally {
    res.commits = keep ? await commitCount(wt.path, base).catch(() => 0) : 0;
    keep = res.commits > 0;
    if (keep) res.branch = wt.branch;
    await removeWorktree(root, wt, !keep).catch(() => {});
  }
}
