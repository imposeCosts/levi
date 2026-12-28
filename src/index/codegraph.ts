import { readdirSync, renameSync, rmSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Config } from "../config/schema.js";
import { boxed, onPath } from "./box.js";
import { indexFor } from "./store.js";

/** CodeGraph (https://github.com/colbymchenry/codegraph): who calls this function, and what depends on it. */

const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|go|java|kts?|scala|php|cs|rs|c|cc|cpp|cxx|h|hh|hpp|m|mm|swift|dart|r|lua|luau|rb)$/i;
const ENV = { CODEGRAPH_TELEMETRY: "0" };

export const indexOff = () => /^(0|off|false)$/i.test(process.env.LEVI_CODE_INDEX ?? "");
export const codegraphReady = (cfg: Config | undefined) => !indexOff() && cfg?.codeIndex.codegraph !== false && process.platform === "linux" && !!onPath("codegraph") && !!onPath("bwrap");

export async function index(root: string): Promise<string> {
  const program = onPath("codegraph");
  if (!program) throw new Error("CodeGraph is not installed");
  return indexFor(root, "codegraph-1", CODE, async (dir) => {
    const src = path.join(dir, "src");
    const r = await boxed(program, ["init", src, "--yes", "--local-only"], { dir: src, timeoutMs: 5 * 60_000, env: ENV });
    if (r.exitCode !== 0) throw new Error(`CodeGraph could not index the code: ${r.timedOut ? "it took more than 5 minutes" : (r.stderr || r.stdout).trim().slice(-200)}`);
    // The index is enough to answer: keep no second copy of the code.
    for (const f of readdirSync(src)) if (f !== ".codegraph") rmSync(path.join(src, f), { recursive: true, force: true });
    renameSync(src, path.join(dir, "index"));
  });
}

const Node = z.object({ name: z.string(), kind: z.string().default(""), filePath: z.string(), startLine: z.number().int().positive(), lines: z.array(z.number().int().positive()).default([]) });
const Answer = z.object({ definitions: z.array(z.object({ definition: Node, callers: z.array(Node).default([]), affected: z.array(Node).default([]) })).default([]) });
export type CodeNode = z.infer<typeof Node>;
export type CodeAnswer = z.infer<typeof Answer>["definitions"];

/** null: there is no function or method of that name. */
export async function ask(root: string, what: "callers" | "impact", symbol: string, o: { file?: string; depth?: number }): Promise<CodeAnswer | null> {
  const dir = path.join(await index(root), "index");
  const program = onPath("codegraph")!;
  const args = [what, "--json", ...(o.file ? [`--file=${o.file}`] : []), ...(what === "callers" ? ["--limit=100"] : [`--depth=${o.depth ?? 2}`]), "--", symbol];
  const r = await boxed(program, args, { dir, timeoutMs: 60_000, env: ENV });
  const start = r.stdout.indexOf("{");
  if (r.exitCode === 0 && start < 0 && /not found/i.test(r.stdout + r.stderr)) return null;
  if (r.exitCode !== 0 || start < 0) throw new Error(`CodeGraph gave no answer: ${(r.stderr || r.stdout).trim().slice(-200)}`);
  return Answer.parse(JSON.parse(r.stdout.slice(start, r.stdout.lastIndexOf("}") + 1))).definitions;
}
