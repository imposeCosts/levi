import { appendFileSync, closeSync, constants, existsSync, lstatSync, openSync, readFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { type LedgerEntry, Severity } from "../config/schema.js";
import type { ProjectState } from "../config/state.js";
import { log } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import type { AgentResult } from "./backend.js";

/**
 * What each attempt of a fix or test agent came to, in .levi/private/routing.jsonl: to see which
 * model solves what, and at what cost. No code, no paths, no text of a finding; nothing is sent.
 */

export const CHECKS = ["no-change", "scope", "rescan", "recheck", "options", "regression-test", "tests", "browser", "review", "agent-error", "with-patch", "without-patch"] as const;
export type FailedCheck = (typeof CHECKS)[number];

const Outcome = z.object({
  at: z.string(),
  role: z.enum(["fix", "test"]),
  cwe: z.array(z.string().regex(/^CWE-\d+$/)),
  language: z.string(),
  severity: Severity,
  level: z.enum(["easy", "normal", "hard"]),
  attempt: z.number().int(),
  backend: z.string().optional(),
  model: z.string().optional(),
  result: z.enum(["accepted", "rejected", "false_positive", "not_fixable", "not_testable", "error"]),
  check: z.enum(CHECKS).optional(),
  cost: z.number().optional(),
  tokens: z.number().optional(),
  ms: z.number().optional(),
});
export type Outcome = z.infer<typeof Outcome>;
export type Told = Pick<Outcome, "role" | "attempt" | "result" | "check"> & { run?: AgentResult };

const LANGUAGES: Array<[RegExp, string]> = [
  [/\.[cm]?tsx?$/i, "TypeScript"],
  [/\.[cm]?jsx?$/i, "JavaScript"],
  [/\.py$/i, "Python"],
  [/\.go$/i, "Go"],
  [/\.(java|kt)$/i, "Java/Kotlin"],
  [/\.rs$/i, "Rust"],
  [/\.rb$/i, "Ruby"],
  [/\.php$/i, "PHP"],
  [/\.cs$/i, "C#"],
  [/\.(c|cc|cpp|h|hpp)$/i, "C/C++"],
  [/\.(ya?ml|json|toml|tf|hcl)$/i, "configuration"],
];
const languageOf = (file = "") => LANGUAGES.find(([re]) => re.test(file))?.[1] ?? "other";

const FILE = "routing.jsonl";
const MAX_BYTES = 2_000_000;

export function recordOutcome(state: ProjectState, f: LedgerEntry, level: Outcome["level"], t: Told): void {
  try {
    const u = t.run?.usage;
    const o: Outcome = {
      at: new Date().toISOString(),
      role: t.role,
      cwe: f.cwe.flatMap((c) => /^CWE-\d+/.exec(c)?.[0] ?? []),
      language: languageOf(f.file),
      severity: f.severity,
      level,
      attempt: t.attempt,
      backend: t.run?.backend,
      model: t.run?.model,
      result: t.result,
      check: t.check,
      cost: u?.cost_usd,
      tokens: u?.reported ? u.input_tokens + u.cache_read_tokens + u.output_tokens : undefined,
      ms: t.run?.ms,
    };
    const file = path.join(state.ensurePrivate(), FILE);
    confineWrite(state.root, path.relative(state.root, file));
    if ((lstatSync(file, { throwIfNoEntry: false })?.size ?? 0) > MAX_BYTES) {
      const lines = readFileSync(file, "utf8").split("\n");
      writeFileNoFollow(file, lines.slice(Math.floor(lines.length / 2)).join("\n"));
    }
    const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      appendFileSync(fd, `${JSON.stringify(o)}\n`);
    } finally {
      closeSync(fd);
    }
  } catch (e) {
    log.debug(`outcome not recorded: ${(e as Error).message}`); // never breaks a fix
  }
}

export function readOutcomes(state: ProjectState): Outcome[] {
  const file = state.p("private", FILE);
  if (!existsSync(file) || !lstatSync(file).isFile()) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .flatMap((l) => {
      try {
        const o = Outcome.safeParse(JSON.parse(l));
        return o.success ? [o.data] : [];
      } catch {
        return [];
      }
    });
}

function groupBy<T>(list: T[], key: (t: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const t of list) out.set(key(t), [...(out.get(key(t)) ?? []), t]);
  return out;
}

export interface ModelScore {
  role: Outcome["role"];
  level: Outcome["level"];
  model: string;
  tries: number;
  accepted: number;
  /** The check that stopped it most often. */
  stoppedBy?: string;
  /** Average per attempt, of those that reported one. */
  cost?: number;
}

export function scores(all: Outcome[]): ModelScore[] {
  const groups = groupBy(
    all.filter((o) => o.backend),
    (o) => JSON.stringify([o.role, o.level, `${o.backend}${o.model ? ` ${o.model}` : " (its default model)"}`]),
  );
  return [...groups]
    .map(([key, list]) => {
      const [role, level, model] = JSON.parse(key) as [Outcome["role"], Outcome["level"], string];
      const checks = [
        ...groupBy(
          list.filter((o) => o.check),
          (o) => o.check!,
        ),
      ].sort((a, b) => b[1].length - a[1].length);
      const costs = list.flatMap((o) => o.cost ?? []);
      return {
        role,
        level,
        model,
        tries: list.length,
        accepted: list.filter((o) => o.result === "accepted").length,
        stoppedBy: checks[0]?.[0],
        cost: costs.length ? costs.reduce((a, b) => a + b, 0) / costs.length : undefined,
      };
    })
    .sort((a, b) => `${a.role}${a.level}`.localeCompare(`${b.role}${b.level}`) || b.tries - a.tries);
}
