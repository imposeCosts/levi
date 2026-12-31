import { randomBytes } from "node:crypto";
import { z } from "zod";
import { clip } from "../util/untrusted.js";
import type { Page } from "./chrome.js";

/**
 * What the browser agent writes and levi carries out: steps on the app's own pages, and what must be
 * seen. The agent never holds the browser; and whether something was seen, code decides.
 */
const Path = z.string().min(1).max(4000);
const Selector = z.string().min(1).max(500);
const Step = z.discriminatedUnion("do", [
  z.strictObject({ do: z.literal("open"), path: Path }),
  z.strictObject({ do: z.literal("fill"), selector: Selector, value: z.string().max(4000) }),
  z.strictObject({ do: z.literal("click"), selector: Selector }),
  z.strictObject({
    do: z.literal("request"),
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
    path: Path,
    body: z.string().max(10_000).optional(),
    contentType: z.string().max(100).optional(),
  }),
  z.strictObject({ do: z.literal("new_visitor") }),
]);
export type Step = z.infer<typeof Step>;
const Steps = z.array(Step).min(1).max(20);

const Evidence = z.discriminatedUnion("type", [
  /** A script ran: a dialog shows the marker. */
  z.strictObject({ type: z.literal("dialog") }),
  /** The browser was sent to a host the attacker chose: its name holds the marker. */
  z.strictObject({ type: z.literal("leaves") }),
  /** A text that this visitor should not get to see. */
  z.strictObject({ type: z.literal("text"), text: z.string().min(4).max(500) }),
]);
export type Evidence = z.infer<typeof Evidence>;

export const Proof = z.object({
  exploit: z.object({ steps: Steps, evidence: Evidence }),
  normal: z.object({ steps: Steps, expect: z.string().min(2).max(500) }),
});
export type Proof = z.infer<typeof Proof>;

/** Stands for a new random word in every run, so that nothing left from before, or always there, counts. */
export const MARKER = "{{marker}}";

/** The evidence a kind of vulnerability needs. Text on a page shows no script that ran, and no redirect. */
export function wrongEvidence(cwe: string[], e: Evidence): string | null {
  if (cwe.some((c) => /^CWE-(79|80)$/.test(c)) && e.type !== "dialog") return 'cross-site scripting needs the evidence "dialog": the script has to run';
  if (cwe.includes("CWE-601") && e.type !== "leaves") return 'an open redirect needs the evidence "leaves"';
  return null;
}

export interface Outcome {
  /** The evidence was seen. */
  evidence: boolean;
  /** `expect` was seen. */
  expected: boolean;
  /** The step that could not be done. */
  failed?: string;
  /** For the agent: what happened. Comes from the app, so it is untrusted. */
  told: string;
}

/** Carries out steps as a new visitor. */
export async function play(page: Page, steps: Step[], evidence: Evidence, expect = ""): Promise<Outcome> {
  const marker = `levi${randomBytes(5).toString("hex")}`;
  const put = (s: string) => s.replaceAll(MARKER, marker);
  await page.newVisitor();
  page.watch();
  const lines: string[] = [];
  let answer = "";
  let texts = "";
  let failed: string | undefined;
  for (const [i, s] of steps.entries()) {
    const name = `${i + 1}. ${s.do} ${"path" in s ? s.path : "selector" in s ? s.selector : ""}`.trim();
    try {
      if (s.do === "open") await page.open(put(s.path));
      else if (s.do === "fill") await page.fill(s.selector, put(s.value));
      else if (s.do === "click") await page.click(s.selector);
      else if (s.do === "new_visitor") await page.newVisitor();
      else {
        const r = await page.request(s.method, put(s.path), s.body === undefined ? undefined : put(s.body), s.contentType);
        answer = r.body;
        lines.push(`${name}: status ${r.status}`);
        continue;
      }
      answer = "";
      lines.push(`${name}: done`);
    } catch (e) {
      failed = `${name}: ${(e as Error).message}`;
      lines.push(failed);
      break;
    }
  }
  const at = await page.look();
  texts = `${at.text}\n${answer}`;
  const r = page.record;
  const seen =
    evidence.type === "dialog" ? r.dialogs.some((d) => d.includes(marker)) : evidence.type === "leaves" ? r.left.some((u) => new URL(u).hostname.includes(marker)) : texts.includes(put(evidence.text));
  const told = [
    `marker in this run: ${marker}`,
    ...lines,
    `page at the end: ${at.url || "(none)"}${r.status ? `, status ${r.status}` : ""}`,
    `dialogs: ${JSON.stringify(r.dialogs.slice(0, 5))}`,
    `tried to leave to: ${JSON.stringify(r.left.slice(0, 5))}`,
    ...(r.errors.length ? [`script errors: ${JSON.stringify(r.errors.slice(0, 5))}`] : []),
    `text:\n${clip(at.text, 3000)}`,
    ...(answer ? [`last answer:\n${clip(answer, 3000)}`] : []),
    `HTML:\n${clip(at.html, 5000)}`,
  ].join("\n");
  return { evidence: seen, expected: !!expect && texts.includes(put(expect)), failed, told };
}
