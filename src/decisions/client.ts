import { createHash } from "node:crypto";
import { z } from "zod";
import { Config, type Estimate } from "../config/schema.js";
import { loadUserConfigRaw } from "../config/user.js";
import { log } from "../util/log.js";
import type { Question } from "./questions.js";

/**
 * Optional probabilities from a decision model: a small model that answers yes/no questions with a
 * score and writes no text. You run it on this machine with llama.cpp's `llama-server`; levi only
 * talks to its /v1/systemone endpoint.
 *
 * The scores inform people and can change the order of work. Nothing is closed, skipped, approved
 * or rejected because of one: whoever wrote the code can also write it to get a low score. Without
 * the server levi works as it does without the setting.
 */

const TIMEOUT_MS = 60_000;
const CONNECT_TIMEOUT_MS = 3_000;
const MAX_RESPONSE = 256 * 1024;

export type DecisionSettings = Config["decisions"];

const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/i;

/** The base URL, when it is plain http(s) to this machine: code is sent there. */
export function validDecisionUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error(`decisions.url is not a URL: ${raw}`);
  }
  if (!/^https?:$/.test(u.protocol) || !LOOPBACK.test(u.hostname)) throw new Error(`decisions.url must be an address of this machine, such as http://127.0.0.1:8031: ${u.origin}`);
  if (u.username || u.password) throw new Error("decisions.url must not contain credentials");
  return `${u.origin}${u.pathname.replace(/\/+$/, "").replace(/\/v1$/, "")}`;
}

let cached: { value: DecisionSettings | null } | undefined;
let model: Promise<string> | undefined;
/** After a failure the rest of the run goes on without estimates. */
let down = false;

/** The settings with a checked URL, or null when it is off. Only the user's own config counts. Throws on a bad URL. */
export function readDecisionSettings(): DecisionSettings | null {
  const s = Config.shape.decisions.parse(loadUserConfigRaw().decisions);
  return s.enabled ? { ...s, url: validDecisionUrl(s.url) } : null;
}

export function decisionSettings(): DecisionSettings | null {
  if (cached) return cached.value;
  let value: DecisionSettings | null = null;
  try {
    value = readDecisionSettings();
  } catch (e) {
    log.warn(`no estimates: ${(e as Error).message}`);
  }
  cached = { value };
  return value;
}

/** For tests: forget settings, model and failures. */
export function resetDecisions(): void {
  cached = undefined;
  model = undefined;
  down = false;
}

class Refused extends Error {}

async function call(url: string, timeoutMs: number, body?: unknown): Promise<unknown> {
  const r = await fetch(url, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: "error", // never to another machine
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await r.text();
  if (r.status === 400) throw new Refused(text.slice(0, 200));
  if (r.status === 501) throw new Error("the server's model is not a decision model");
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  if (text.length > MAX_RESPONSE) throw new Error("the answer is too long");
  return JSON.parse(text);
}

const Models = z.object({ data: z.array(z.object({ id: z.string(), architecture: z.object({ output_modalities: z.array(z.string()) }).optional() })).min(1) });

/** The served model's name, short and safe to print. Throws when there is no usable server. */
export async function decisionModel(base: string): Promise<string> {
  const m = Models.parse(await call(`${base}/v1/models`, CONNECT_TIMEOUT_MS)).data[0]!;
  // Older servers do not say what a model puts out.
  if (m.architecture && !m.architecture.output_modalities.includes("decisions")) throw new Error("the server's model is not a decision model");
  const name = m.id
    .split(/[\\/]/)
    .at(-1)!
    .replace(/\.gguf$/i, "")
    .replace(/[^\w.:-]/g, "")
    .slice(0, 60);
  return name || "unnamed model";
}

const Answer = z.object({ answers: z.object({ q: z.object({ noul: z.number().min(0).max(1) }) }) });

const reason = (e: unknown): string => {
  const x = e as Error & { cause?: { code?: string } };
  if (x.name === "TimeoutError") return "no answer in time";
  if (x instanceof z.ZodError || x instanceof SyntaxError) return "the answer has an unexpected form";
  return x.cause?.code ?? x.message;
};

/** Hash of what a question would read, to see whether an earlier estimate still holds. */
export const inputHash = (state: string) => createHash("sha256").update(state).digest("hex").slice(0, 16);

/** The model that answers now, or null when estimates are off or failed before. */
export async function activeModel(): Promise<string | null> {
  const s = decisionSettings();
  if (!s || down) return null;
  try {
    return await (model ??= decisionModel(s.url));
  } catch (e) {
    giveUp(s.url, e);
    return null;
  }
}

function giveUp(url: string, e: unknown): void {
  if (!down) log.warn(`no estimates for the rest of this run: decision model at ${url}: ${reason(e)}`);
  down = true;
}

/** The probability of "yes", or null: off, no server, or a question the server refused. Never throws. */
export async function estimate(q: Question, state: string): Promise<Estimate | null> {
  const name = await activeModel();
  const s = decisionSettings();
  if (!name || !s) return null;
  try {
    const raw = await call(`${s.url}/v1/systemone`, TIMEOUT_MS, { state, questions: { q: { type: "noul", instructions: q.instructions, criteria: q.criteria } } });
    return { p: Answer.parse(raw).answers.q.noul, model: name, question: q.id, input: inputHash(state) };
  } catch (e) {
    if (e instanceof Refused) log.debug(`${q.id} refused: ${e.message}`);
    else giveUp(s.url, e);
    return null;
  }
}

export const percent = (p: number) => `${Math.round(p * 100)}%`;

/** For `levi doctor`. */
export async function decisionStatus(): Promise<{ ok: boolean; detail: string }> {
  try {
    const s = readDecisionSettings();
    if (!s) return { ok: false, detail: "off — optional: decisions.enabled in ~/.config/levi/config.yaml" };
    try {
      return { ok: true, detail: `${await decisionModel(s.url)} at ${s.url}` };
    } catch (e) {
      return { ok: false, detail: `${s.url}: ${reason(e)} — scans and fixes run without estimates` };
    }
  } catch (e) {
    return { ok: false, detail: (e as Error).message };
  }
}
