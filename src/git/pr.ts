import { createHash } from "node:crypto";
import os from "node:os";
import { baseVector } from "../util/cvss.js";
import type { LedgerEntry } from "../config/schema.js";
import { redact } from "../util/events.js";
import { run } from "../util/exec.js";
import { git } from "./clones.js";

const MAX_COMMITS = 20;

/** Outside text (finding titles, package names) as a code span: no mentions, issue links or HTML on GitHub. */
export const code = (s: string, max = 120) =>
  `\`${
    s
      .replace(/[`\p{Cc}]/gu, " ")
      .trim()
      .slice(0, max) || "(no subject)"
  }\``;

/**
 * Outside text as readable prose: `code` stays code; nothing else is markup, and no mention, issue
 * reference, link or closing keyword works on GitHub.
 */
export function prose(s: string, max = 700): string {
  const flat = s
    .replace(/[\p{Cc}\p{Cf}]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  // At the end of a sentence where there is one, else between words.
  const part = flat.slice(0, max);
  const stop = Math.max(part.lastIndexOf(". "), part.lastIndexOf("! "), part.lastIndexOf("? "));
  const cut = flat.length <= max ? flat : stop > max / 3 ? part.slice(0, stop + 1) : `${part.replace(/\s+\S*$/, "")} …`;
  const zw = "\u200b";
  return cut
    .split(/(`[^`]+`)/)
    .map((part) =>
      /^`[^`]+`$/.test(part)
        ? code(part.slice(1, -1), max)
        : part
            .replace(/[\\*_~[\]()|`!]/g, "\\$&")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/[@#]/g, `$&${zw}`)
            .replace(/:\/\//g, `:${zw}//`)
            .replace(/\bwww\./gi, `www${zw}.`)
            .replace(/\bGH-(?=\d)/gi, `GH${zw}-`),
    )
    .join("");
}

/** Subjects of the commits on `branch` since `base`, oldest first. */
export async function subjects(cwd: string, base: string, branch: string): Promise<string[]> {
  return (await git(cwd, ["log", "--reverse", "--format=%s", `${base}..refs/heads/${branch}`])).split("\n").filter(Boolean);
}

const PARTS = ["Problem", "Impact", "Fix", "Behaviour", "Not covered", "Check by hand"] as const;
type Explanation = Partial<Record<(typeof PARTS)[number] | "Details", string>>;

/** The labelled lines of a text, whatever is between them. */
function parts(text: string): Explanation {
  const out: Explanation = {};
  const all = [...text.matchAll(/^(Problem|Impact|Fix|Behaviour|Not covered|Check by hand|Details): */gm)];
  all.forEach((m, i) => {
    const value = text
      .slice(m.index + m[0].length, all[i + 1]?.index)
      .replace(/\s+/g, " ")
      .trim();
    if (value) out[m[1] as keyof Explanation] ??= value;
  });
  return out;
}

/** The fix agent's explanation as it goes into the commit: known labels only, one line each. */
export function explained(text: string | undefined): string {
  const p = parts(text ?? "");
  return PARTS.flatMap((k) => (p[k] ? [`${k}: ${p[k]!.slice(0, 900)}`] : [])).join("\n\n");
}

interface Commit {
  subject: string;
  body: string;
}

/** A branch by name, or a commit by its full id. */
const refOf = (at: string) => (/^[0-9a-f]{40,64}$/.test(at) ? at : `refs/heads/${at}`);

async function commits(cwd: string, base: string, at: string): Promise<Commit[]> {
  const out = await git(cwd, ["log", "--reverse", "--no-merges", "-z", "--format=%s%n%b", `${base}..${refOf(at)}`]);
  return out
    .split("\0")
    .filter((c) => c.trim())
    .map((c) => {
      const [subject = "", ...body] = c.split("\n");
      return {
        subject,
        body: body
          .join("\n")
          .replace(/^levi-(version|agent|reviewer): .*$/gm, "")
          .trim(),
      };
    });
}

/** What levi wrote into a commit of `levi fix` (commands/fix.ts) or `levi deps` (commands/deps.ts). */
const fixed = (c: Commit) => {
  const m = /^(.+) at (.+):(\d+|\?)\nlevi-finding: (\S+)\n*([\s\S]*)$/.exec(c.body);
  if (!c.subject.startsWith("fix(security): ") || !m) return null;
  const at = m[5]!.search(/^(Regression test|Tests)\b/m);
  // levi's own last lines.
  const end = /(?:\nBrowser: (.+))?(?:\nAttack: (.+))?$/.exec(m[5]!.trimEnd())!;
  const text = m[5]!.trimEnd().slice(0, end.index);
  return {
    title: c.subject.slice(15),
    rule: m[1]!,
    place: `${m[2]}${m[3] === "?" ? "" : `:${m[3]}`}`,
    id: m[4]!,
    change: (at < 0 ? text : text.slice(0, at)).trim(),
    test: at < 0 ? "" : text.slice(at).trim(),
    browser: end[1],
    attack: end[2],
  };
};
const bumped = (c: Commit) => {
  const m = /^deps: bump (\S+) from (\S+) to (\S+)$/.exec(c.subject);
  return m && { name: m[1]!, from: m[2]!, to: m[3]!, why: /^Reason: (.+)$/m.exec(c.body)?.[1] ?? "" };
};

/** Changes levi makes without a finding: the subject says which one. */
const STANDARD = /^(ci: harden \S+|build: harden package manager settings$|build: upgrade |fix: adapt code to )/;

/** What a branch (or commit) fixes, as hashes: to see that two pull requests do the same. `unknown`: commits levi cannot tell this of. */
export async function fixIds(cwd: string, base: string, at: string): Promise<{ ids: string[]; unknown: number }> {
  const all = (await commits(cwd, base, at)).map((c) => {
    const f = fixed(c);
    const d = bumped(c);
    return f ? idOf(f.id) : d ? idOf(`${d.name}@${d.to}`) : STANDARD.test(c.subject) ? idOf(c.subject) : null;
  });
  return { ids: [...new Set(all.filter((i) => i !== null))], unknown: all.filter((i) => i === null).length };
}
export const idOf = (what: string) => createHash("sha256").update(what).digest("hex").slice(0, 16);

const START = "<!-- levi:start -->";
const END = "<!-- levi:end -->";
const IDS = /<!-- levi-fixes: ([0-9a-f ]*) -->/;

/** GitHub takes 65,536 characters. */
const MAX_BODY = 50_000;
const fit = (s: string) => (s.length > MAX_BODY ? `${s.slice(0, s.lastIndexOf("\n", MAX_BODY))}\n\n(cut: the commits have the rest)` : s);
/** levi's part of a description. Text outside the marks is yours, and stays when levi updates it. */
export const block = (body: string, ids: string[]) => `${START}\n${fit(body.replaceAll("<!--", "&lt;!--"))}\n\n<!-- levi-fixes: ${[...new Set(ids)].slice(0, 300).join(" ")} -->\n${END}`;
export const isOurs = (body: string): boolean => body.includes(START);
export const checksIn = (body: string): string => /^## How it was checked\n\n([\s\S]*?)(?=\n\n(?:## |<!--)|$(?![\s\S]))/m.exec(body)?.[1]?.trim() ?? "";
export const idsIn = (body: string): string[] => IDS.exec(body)?.[1]?.split(" ").filter(Boolean) ?? [];

/** The description with levi's part replaced; null when it has none, or not exactly one. */
export function withBlock(old: string, next: string): string | null {
  const from = old.indexOf(START);
  const to = old.indexOf(END);
  if (from < 0 || to < from || old.indexOf(START, from + 1) >= 0 || old.indexOf(END, to + 1) >= 0) return null;
  return old.slice(0, from) + next + old.slice(to + END.length);
}

/**
 * The pull request description: for each fix, in plain words, what was wrong, what it could lead to,
 * how it is fixed and which test proves it, then the updates, the other commits, and what a reviewer must know (`notes`). `findings`
 * adds severity and the problem itself. Only what this branch fixes is named: findings that are
 * still open stay in .levi/reports, and so do the steps of an attack.
 */
export async function prBody(cwd: string, base: string, branch: string, notes: string[] = [], findings: LedgerEntry[] = []): Promise<string> {
  const list = await commits(cwd, base, branch);
  const size = (await git(cwd, ["diff", "--no-ext-diff", "--shortstat", base, refOf(branch)])).trim();
  const byId = new Map(findings.map((f) => [f.fingerprint, f]));
  // The last one counts: a pull request that was updated can have two commits for one finding.
  const last = <T>(all: T[], key: (x: T) => string) => [...new Map(all.map((x) => [key(x), x])).values()];
  const fixes = last(
    list.flatMap((c) => fixed(c) ?? []),
    (f) => f.id,
  );
  const bumps = last(
    list.flatMap((c) => bumped(c) ?? []),
    (b) => b.name,
  );
  const other = last(
    list.filter((c) => !fixed(c) && !bumped(c)),
    (c) => (STANDARD.test(c.subject) ? c.subject : `${c.subject}\0${c.body}`),
  );
  const count = (n: number, one: string, many: string) => (n ? [`${n} ${n === 1 ? one : many}`] : []);
  const what = [...count(fixes.length, "security problem", "security problems"), ...count(bumps.length, "dependency update", "dependency updates")];
  const more = (n: number) => (n > 0 ? [`- and ${n} more`] : []);
  const out = [`${what.length ? `Fixes ${what.join(" and ")}. ` : ""}**${list.length} commit${list.length === 1 ? "" : "s"}**${size ? `, ${size}` : ""}`];

  if (fixes.length) {
    out.push("", "## What this fixes");
    fixes.slice(0, MAX_COMMITS).forEach((f, i) => {
      const e = byId.get(f.id);
      const cwe = (e?.cwe ?? [])
        .slice(0, 2)
        .filter((c) => /^CWE-\d+$/.test(c))
        .map((c) => `[${c}](https://cwe.mitre.org/data/definitions/${c.slice(4)}.html)`);
      // Only the base: who can reach the system and what it holds are nobody else's business.
      const score = e?.cvss ? `CVSS ${e.cvss.source === "estimate" ? "about " : ""}${e.cvss.base.toFixed(1)} (${code(baseVector(e.cvss.vector), 200)})` : "";
      const p = parts(f.change);
      const plain = !!(p.Problem || p.Fix);
      // An agent's finding ends with how to attack it: that does not belong in public before the fix is merged.
      const found = (e?.message ?? "").replace(/ ?\bHow: [\s\S]*$/, "");
      const say = (title: string, text: string | undefined, max = 900) => (text ? out.push("", `**${title}** ${prose(text, max)}`) : 0);
      out.push("", `### ${i + 1}. ${prose(e?.title ?? f.title, 200)}`, "", [e?.severity ? `Severity: **${e.severity}**` : "", score, ...cwe, code(f.place, 200)].filter(Boolean).join(" · "));
      say("What was wrong.", p.Problem ?? (found !== e?.title ? found : ""));
      say("What it could lead to.", p.Impact);
      say("How it is fixed.", p.Fix ?? (plain ? p.Details : (p.Details ?? f.change)));
      say("What changes in normal use.", p.Behaviour);
      if (!/^(nothing|none)( known)?\.?$/i.test(p["Not covered"] ?? "")) say("What it does not cover.", p["Not covered"]);
      const t = /^Regression test \((.*?)\): (.+)(?:\n([\s\S]*?))?(?:\nRun it: (.+))?$/.exec(f.test);
      if (t) {
        out.push(
          "",
          `**Test.** Added ${t[2]!
            .split(", ")
            .map((x) => code(x))
            .join(", ")}. levi ran it twice: it fails without this fix and passes with it.`,
        );
        if (t[3]?.trim()) out.push("", `It checks: ${prose(t[3], 500)}`);
        if (t[4]) out.push("", `Run it: ${code(t[4], 300)}`);
      } else {
        const why = /^Regression test: none — ([\s\S]*)$/.exec(f.test)?.[1];
        out.push("", why ? `**No automated test proves this fix.** Reason: ${prose(why, 400)}` : f.test ? `**Test.** ${prose(f.test, 400)}` : "**No automated test proves this fix.**");
      }
      say("In a browser.", f.browser, 400);
      say("Attacked.", f.attack, 400);
      say("Check it by hand.", p["Check by hand"], 400);
      if (plain && (found || p.Details)) {
        out.push("", "<details><summary>Technical details</summary>", "");
        if (found && found !== e?.title) out.push(`Finding: ${prose(found, 1500)}`, "");
        if (p.Details) out.push(`Change: ${prose(p.Details, 1500)}`, "");
        out.push(`Found by ${code(f.rule)}`, "", "</details>");
      }
    });
    if (fixes.length > MAX_COMMITS) out.push("", ...fixes.slice(MAX_COMMITS, 2 * MAX_COMMITS).map((f) => `- ${code(f.title)} at ${code(f.place)}`), ...more(fixes.length - 2 * MAX_COMMITS));
  }
  if (bumps.length) {
    const cell = (s: string) => code(s.replaceAll("|", " "));
    out.push(
      "",
      "## Dependency updates",
      "",
      "| package | from | to | why |",
      "|---|---|---|---|",
      ...bumps.slice(0, 50).map((b) => `| ${cell(b.name)} | ${cell(b.from)} | ${cell(b.to)} | ${prose(b.why, 200) || "—"} |`),
    );
    if (bumps.length > 50) out.push("", ...more(bumps.length - 50));
  }
  if (other.length) {
    out.push("", fixes.length || bumps.length ? "## Other commits" : "## Commits", "");
    // What levi explains in its own commits is shown; yours are listed by subject.
    out.push(
      ...other.slice(0, MAX_COMMITS).map((c) => `- ${code(c.subject)}${/^(ci: harden|fix: adapt code to|build: upgrade) /.test(c.subject) && c.body ? `: ${prose(c.body, 500)}` : ""}`),
      ...more(other.length - MAX_COMMITS),
    );
  }
  if (notes.length) out.push("", "## How it was checked", "", ...notes);
  if (fixes.length)
    out.push("", "## For the reviewer", "", "An agent wrote these changes. Check that each one fixes the cause, that the feature still works, and that the same mistake is not left in similar code.");
  // An agent wrote part of this, and it may become public: no keys, and no paths of this computer.
  return redact(out.join("\n")).replaceAll(os.homedir(), "~");
}

/** The default branch of "origin", asked from the remote itself. */
export async function defaultBranch(root: string): Promise<string> {
  const name = /^ref: refs\/heads\/(\S+)\tHEAD$/m.exec(await git(root, ["ls-remote", "--symref", "origin", "HEAD"], true))?.[1];
  if (!name) throw new Error("origin does not say what its default branch is: name it with --base <branch>");
  return name;
}

export async function validBranchName(name: string): Promise<boolean> {
  return !name.startsWith("-") && (await run("git", ["check-ref-format", `refs/heads/${name}`], { timeoutMs: 10_000 })).exitCode === 0;
}
