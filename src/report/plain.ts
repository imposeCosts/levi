import { hasWork } from "../commands/autopilot.js";
import type { DepDecision } from "../commands/deps.js";
import type { Plan, PlanItem, RefTarget } from "../plan/plan.js";

/**
 * Results in plain words, for `levi go`. Every sentence here is levi's own: titles come from
 * scanners and agents that read the repository, so they are shown as names, never as something to
 * do, and no step or command from them is passed on.
 */

/** One line, without control characters that could redraw the terminal. */
export const oneLine = (s: string, max = 140): string =>
  s
    .replace(/[\p{Cc}\p{Cf}]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);

const DANGER: Array<[RegExp, string]> = [
  [/^CWE-(89|564|943)$/, "Someone could read, change or delete everything in your database."],
  [/^CWE-(79|80)$/, "Someone could run their own code in your visitors' browsers and take over their accounts."],
  [/^CWE-(77|78|94|95|502|1336)$/, "Someone could run their own programs on your server."],
  [/^CWE-(22|23|73)$/, "Someone could read or overwrite files on your server."],
  [/^CWE-918$/, "Someone could make your server open private addresses for them."],
  [/^CWE-(287|306|862|863|639|284|285|732|276)$/, "Someone could see or change data that is not theirs."],
  [/^CWE-352$/, "Another website could act in your app as a user who is logged in."],
  [/^CWE-(798|259|321|312|522|200)$/, "Someone who finds this key or data can use it as if they were you."],
  [/^CWE-(327|328|326|330|338|916)$/, "Protected data, such as passwords, could be cracked."],
  [/^CWE-(1357|829|494|1104)$/, "Your app could pull in code from somebody else that you never checked."],
];

const isSecret = (r: RefTarget) => !!r.finding && (r.finding.tool.startsWith("gitleaks") || r.finding.cwe.some((c) => /^CWE-(798|321|259)$/.test(c)));

export function danger(item: PlanItem, refs: RefTarget[]): string {
  const of = refs.filter((r) => item.refs.includes(r.ref));
  if (of.some((r) => r.kind === "removal")) return "This package was made to do harm. Treat every password and key on computers that installed it as stolen.";
  if (of.some(isSecret) || item.kind === "secret") return "Anyone who can see your code can use this key as if they were you.";
  for (const [re, text] of DANGER) if (of.some((r) => r.finding?.cwe.some((c) => re.test(c)))) return text;
  if (of.some((r) => r.kind === "dependency" || r.finding?.packageName)) return "A package your app uses has a security problem that is publicly known.";
  if (of.some((r) => r.finding?.ruleId.startsWith("levi.eol."))) return "This version gets no more security fixes.";
  if (item.kind === "ci-hardening") return "Someone could tamper with the robot that builds your app.";
  return "This makes your app easier to attack.";
}

const KEY_STEPS = [
  "Log in to the service the key belongs to and create a new key.",
  "Put the new key in your hosting provider's settings (often called environment variables), not in the code.",
  "Check that your app works, then delete the old key at the service.",
  "Look at the service's usage or billing page for anything that was not you.",
  "Taking the key out of the code is not enough: old versions of your code still hold it.",
];

/** Waiting helps against a version that is too new, and against nothing else. Only the gate's own words decide. */
function heldStep(name: string, dep: DepDecision | undefined): string {
  const said = [...(dep?.gate?.reasons ?? []), ...(dep?.gate?.signals ?? [])];
  const has = (re: RegExp) => said.some((s) => re.test(s));
  if (has(/^version is deprecated$/))
    return `Do not wait with ${name}: its makers have withdrawn support for the version that levi found, and time does not change that. Ask your coding assistant to find a supported version without the problem, or another package.`;
  if (has(/^published [\d.]+ days ago \(cooldown/))
    return `Wait with ${name}: the new version is only a few days old, and bad versions are mostly found in the first days. Run \`levi go\` again in a week.`;
  if (has(/^licence .* is not allowed by the policy$/)) return `Decide about ${name}: your settings do not allow the licence of the new version.`;
  if (has(/^no supply-chain source|^Socket required|^OSV unavailable/) || /^(agent review failed|needs review, but no agent|its files could not be read)/.test(dep?.note ?? ""))
    return `The new version of ${name} could not be checked. Run \`levi go\` again later.`;
  return `Look at ${name} yourself before you update: levi was not sure that the new version is safe. Ask \`levi chat\` why.`;
}

/** What a person has to do about an item. Empty when levi can do all of it. */
export function humanSteps(item: PlanItem, plan: Plan): string[] {
  const refs = plan.context.refs.filter((r) => item.refs.includes(r.ref));
  const steps: string[] = [];
  if (refs.some(isSecret) || item.kind === "secret") steps.push(...KEY_STEPS);
  for (const r of refs.filter((x) => x.kind === "removal"))
    steps.push(`Remove the package ${oneLine(r.removal?.name ?? r.label)} from your app now, then replace the keys and passwords your app uses.`);
  for (const r of refs.filter((x) => x.kind === "dependency" && x.dep?.final !== "allow")) {
    const name = oneLine(r.dep?.candidate.name ?? r.label);
    steps.push(r.dep?.final === "block" ? `Do not update ${name} yet: the new version looks unsafe.` : heldStep(name, r.dep));
  }
  if (refs.some((r) => r.finding?.ruleId.startsWith("app.supabase.")))
    steps.push(
      "In the Supabase dashboard, open Advisors > Security Advisor: it lists the tables that are open to everyone.",
      "Ask your coding assistant to write a new migration that switches on row level security for them, with policies so that people only reach their own data.",
      "Run the migration, then try your app as two different users.",
    );
  if (refs.some((r) => r.finding?.ruleId.startsWith("app.firebase.")))
    steps.push("After the fix, publish the rules to Firebase (`firebase deploy --only firestore:rules,storage,database`): until then the old ones stay active.");
  if (refs.some((r) => r.finding?.ruleId === "app.secret-in-browser"))
    steps.push("If the app was ever online, create a new key at the service, put it in your hosting provider's settings, and delete the old one.");
  if (steps.length || hasWork(item, plan)) return steps;
  if (refs.length && refs.every((r) => r.kind === "ci-gap")) return ["Let GitHub check every change for you: see `levi ci init --help`."];
  // The same package can be in two items of a plan: its findings here, its update there.
  const updates = new Set(
    plan.items.filter((i) => i !== item && hasWork(i, plan)).flatMap((i) => plan.context.refs.filter((r) => i.refs.includes(r.ref) && r.dep?.final === "allow").map((r) => r.dep!.candidate.name)),
  );
  const packages = [...new Set(refs.map((r) => r.finding?.packageName))];
  if (packages.length && packages.every((p) => p && updates.has(p)))
    return [`No extra work: levi updates ${packages.map((p) => oneLine(p!)).join(", ")} as part of another item. Check that this item was done.`];
  const places = [...new Set(refs.flatMap((r) => (r.finding?.file ? [`${r.finding.file}${r.finding.line ? ` line ${r.finding.line}` : ""}`] : [])))];
  return [
    places.length
      ? `Ask your coding assistant to look at ${places
          .slice(0, 3)
          .map((p) => oneLine(p))
          .join(", ")} with you, or ask \`levi chat\` to explain it.`
      : "Ask `levi chat` to explain it.",
  ];
}

export interface Sorted {
  now: PlanItem[];
  later: PlanItem[];
  you: PlanItem[];
}

/** What levi fixes now, what can wait, and what only a person can do. A leaked key is both. */
export function sortPlan(plan: Plan): Sorted {
  const mine = plan.items.filter((i) => hasWork(i, plan));
  return { now: mine.filter((i) => i.priority === "now"), later: mine.filter((i) => i.priority !== "now"), you: plan.items.filter((i) => humanSteps(i, plan).length > 0) };
}
