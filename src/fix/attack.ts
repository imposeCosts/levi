import type { Backend } from "../agents/backend.js";
import { field, tag } from "../agents/parse.js";
import { attackPrompt, attackSystem } from "../agents/prompts.js";
import type { Config, LedgerEntry } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { changedFiles } from "../git/worktree.js";
import { failedForWrongReason, isTestPath } from "../testgen/paths.js";
import { builtinFor, runTests, testCommandFor, type TestRun } from "../testgen/run.js";
import { readHead, readWorking, removeExtras, sameAs, type Snapshot, writeSnapshot } from "../testgen/writer.js";
import type { ToolContext } from "../tools/registry.js";
import { plain } from "../util/log.js";

/**
 * Another agent looks for a way around a patch, and levi decides whether it found one. In a browser
 * that is `prove()` on the patched app; here it is two tests: an attack that must still get through,
 * before and after the patch, and harmless use that must work both times. What the agent only argues
 * never rejects a patch.
 */

/**
 * The attack test says this, and only when the harm really happened. A patch that refuses the input
 * with an error makes the same test fail, but without these words.
 */
export const GOT_THROUGH = "LEVI-GOT-THROUGH";

/** Rounds in which the agent may correct its tests. */
const ROUNDS = 2;

/** The two tests of an attack that worked, by path. */
export interface AttackTests {
  attack: string;
  normal: string;
  contents: Snapshot;
}

export type Attacked =
  /** Got past the patch. `how` is for the fix agent. */
  | { outcome: "bypassed"; how: string; tests: AttackTests }
  /** The agent suspects a way, and could not show it. */
  | { outcome: "suspected"; why: string }
  | { outcome: "held"; why: string };

export const attacks = (cfg: Config, f: Pick<LedgerEntry, "severity">): boolean => cfg.fix.attack === "all" || (cfg.fix.attack === "high" && severityRank(f.severity) >= severityRank("high"));

/** What one of the tests says, to show to an agent. */
export const sourceOf = (t: AttackTests, which: "attack" | "normal") => (t.contents.get(t[which])?.toString("utf8") ?? "").slice(0, 6_000);

const passed = (r: TestRun | null) => !!r && !r.timedOut && r.exitCode === 0;
const ended = (r: TestRun | null) => (!r ? "could not run" : r.timedOut ? "timed out" : `exit ${r.exitCode}`);
const quote = (r: TestRun | null) => (r ? `\nOutput:\n${r.output.slice(-1_500)}` : "");

/** Runs one of the two tests with the other one out of the way: without a command for single files the whole suite runs. */
async function runOne(cwd: string, cfg: Config, t: AttackTests, which: "attack" | "normal"): Promise<TestRun | null> {
  writeSnapshot(cwd, new Map([...t.contents].map(([f, c]) => [f, f === t[which] ? c : null])));
  return runTests(cwd, cfg, [t[which]]);
}

/** Why the attack does not count, or null when it got through and levi saw it. */
async function notShown(cwd: string, cfg: Config, t: AttackTests, patched: Snapshot, before: Snapshot): Promise<string | null> {
  const check = async (code: string): Promise<string | null> => {
    const normal = await runOne(cwd, cfg, t, "normal");
    if (!passed(normal)) return `The test of harmless use must pass ${code}, and did not (${ended(normal)}).${quote(normal)}`;
    const attack = await runOne(cwd, cfg, t, "attack");
    if (passed(attack)) return `The attack test passes ${code}: the attack does not get through there.`;
    if (!attack || attack.timedOut) return `The attack test ${ended(attack)} ${code}.`;
    const wrong = failedForWrongReason(attack.output);
    if (wrong) return `The attack test fails to load ${code} ("${wrong}").${quote(attack)}`;
    return attack.output.includes(GOT_THROUGH) ? null : `The attack test fails ${code}, but not because the attack worked: its output does not contain the agreed words.${quote(attack)}`;
  };
  const withPatch = await check("on the patched code");
  if (withPatch) return withPatch;
  try {
    writeSnapshot(cwd, before);
    return await check("on the code before the patch");
  } finally {
    writeSnapshot(cwd, patched);
  }
}

/**
 * Attacks the patch with tests. Expects the worktree to hold the patch and its regression test, and
 * leaves it holding exactly that.
 */
export async function attackWithTests(f: LedgerEntry, env: { backend: Backend; ctx: ToolContext; stateRoot: string; diff: string }): Promise<Attacked> {
  const { ctx } = env;
  const cwd = ctx.root;
  const own = testCommandFor(ctx.cfg, ["<file>"]) ? null : builtinFor([f.file ?? ""]);
  const keep = await changedFiles(cwd);
  const patched = readWorking(cwd, keep);
  const before = readHead(cwd, keep);
  let feedback: string | undefined;
  let claim = "";
  try {
    for (let round = 1; round <= ROUNDS; round++) {
      const { text } = await env.backend.run({
        role: "attack",
        system: attackSystem(GOT_THROUGH, own),
        prompt: attackPrompt(f, env.diff, feedback),
        ctx,
        stateRoot: env.stateRoot,
        label: `attack ${f.fingerprint.slice(0, 16)} round ${round}`,
      });
      const status = (tag(text, "status") ?? field(text, "STATUS") ?? "").toLowerCase();
      const how = tag(text, "how") ?? "";
      const why = plain(how, 600);
      if (status.startsWith("suspected")) return { outcome: "suspected", why: why || "no reason given" };
      if (!status.startsWith("bypass")) return claim ? { outcome: "suspected", why: claim } : { outcome: "held", why: why || "no way around it found" };
      claim = why || "no reason given";

      const changed = (await changedFiles(cwd)).filter((x) => !patched.has(x));
      const clean = (s: string | undefined) => (s ?? "").replace(/^[\s`"'./]+|[\s`"']+$/g, "");
      const attack = clean(tag(text, "attack_test"));
      const normal = clean(tag(text, "normal_test"));
      const contents = readWorking(cwd, changed);
      const both = [attack, normal];
      const wrong = !sameAs(cwd, patched)
        ? "You changed files that are part of the patch or its regression test."
        : attack === normal || changed.length !== 2 || both.some((x) => !changed.includes(x) || !isTestPath(x))
          ? `Write exactly two new test files and name them in <attack_test> and <normal_test>. You changed: ${changed.join(", ") || "nothing"}.`
          : contents.get(attack)?.includes(GOT_THROUGH) || contents.get(normal)?.includes(GOT_THROUGH)
            ? "The agreed words stand in your test in one piece, so they can show up in its output without the attack working. Put them together from two strings."
            : null;
      const tests = { attack, normal, contents };
      feedback = wrong ?? (await notShown(cwd, ctx.cfg, tests, patched, before)) ?? undefined;
      await removeExtras(cwd, patched);
      if (!feedback) return { outcome: "bypassed", how: claim, tests };
    }
    return { outcome: "suspected", why: claim };
  } finally {
    await removeExtras(cwd, patched);
  }
}

/** An attack that got past an earlier patch, on this one. Null when it is stopped and harmless use works. */
export async function repeatAttack(cwd: string, cfg: Config, t: AttackTests): Promise<string | null> {
  const patched = readWorking(cwd, await changedFiles(cwd));
  try {
    const normal = await runOne(cwd, cfg, t, "normal");
    if (!passed(normal)) return `With your change, harmless use no longer works (${ended(normal)}). The test:\n${sourceOf(t, "normal")}${quote(normal)}`;
    const attack = await runOne(cwd, cfg, t, "attack");
    if (passed(attack)) return null;
    if (attack?.output.includes(GOT_THROUGH)) return `An attack that got past your last patch still works. The test:\n${sourceOf(t, "attack")}`;
    // Refused with an error is stopped as well. A test that could not run shows nothing.
    return !attack || attack.timedOut || failedForWrongReason(attack.output)
      ? `The attack that got past your last patch could not be repeated (${ended(attack)}). Keep the entry point callable the same way.${quote(attack)}`
      : null;
  } finally {
    await removeExtras(cwd, patched);
  }
}
