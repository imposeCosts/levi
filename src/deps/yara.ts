import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { sandboxUnavailable } from "../agents/sandbox.js";
import { boxed } from "../index/box.js";
import { yaraRules } from "../setup/tools.js";
import { run, which } from "../util/exec.js";
import { type Contents, packageContents } from "./contents.js";
import type { PackageRef } from "./ecosystems.js";

/**
 * YARA-X (`yr`) with the YARA Forge core rules, both from `levi setup`: does a file in a package look
 * like known malware? Agents cannot read compiled files, so for those this is the only look inside.
 * All files are scanned, not only the compiled ones. Nothing in the package is run.
 */
export type YaraResult = { ok: true; files: number; compiled: number; hits: Array<{ file: string; rule: string }> } | { ok: false; error: string };

export const yaraCovers = (p: { ecosystem: string }) => p.ecosystem === "npm" || p.ecosystem === "pypi" || p.ecosystem === "cargo";

/** What is missing, or null. */
export async function yaraMissing(): Promise<string | null> {
  const missing = [...((await which("yr")) ? [] : ["yara-x"]), ...(yaraRules() ? [] : ["yara-rules"])];
  return missing.length ? `not installed: levi setup ${missing.join(" ")}` : null;
}

const cache = new Map<string, Promise<YaraResult>>();

export function yaraScan(p: PackageRef): Promise<YaraResult> {
  const key = `${p.ecosystem}:${p.name}@${p.version}`;
  let hit = cache.get(key);
  if (!hit) {
    hit = (async () => {
      const why = await yaraMissing();
      return why ? { ok: false as const, error: why } : scanContents(await packageContents(p));
    })().catch((e: unknown) => ({ ok: false as const, error: (e as Error).message.split("\n")[0]!.slice(0, 200) }));
    cache.set(key, hit);
  }
  return hit;
}

export async function scanContents(files: Contents): Promise<YaraResult> {
  const program = await which("yr");
  const rules = yaraRules();
  if (!program || !rules) return { ok: false, error: (await yaraMissing()) ?? "not installed" };
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-yara-"));
  try {
    const at = path.join(dir, "files");
    mkdirSync(at);
    // Numbers for names: an archive's own file names never reach the file system.
    const names = [...files.keys()];
    names.forEach((n, i) => writeFileSync(path.join(at, String(i)), files.get(n)!));
    // `yr` ends with 0 even when it could not open a file. So it must also find a mark that levi left:
    // without that hit nothing was scanned, and no hits would mean nothing.
    const mark = randomBytes(16).toString("hex");
    const own = path.join(dir, "mark.yar");
    writeFileSync(own, `rule levi_mark { strings: $a = "${mark}" condition: $a }\n`);
    writeFileSync(path.join(at, "mark"), mark);
    const args = ["scan", "--disable-warnings", "--output-format", "ndjson", rules, own, at];
    const opts = { timeoutMs: 3 * 60_000 };
    const r = (await sandboxUnavailable()) ? await run("yr", args, opts) : await boxed(program, args, { ...opts, dir, readOnly: true, allowRead: [rules] });
    const error = /^error.*$/m.exec(r.stderr)?.[0];
    if (r.exitCode !== 0 || error) return { ok: false, error: r.timedOut ? "it took more than 3 minutes" : (error ?? (r.stderr.trim() || `exit ${r.exitCode}`)).slice(0, 200) };
    const hits: Array<{ file: string; rule: string }> = [];
    let marked = false;
    for (const line of r.stdout.split("\n").filter((l) => l.trim())) {
      const o = JSON.parse(line) as { path: string; rules: Array<{ identifier: string }> };
      const n = path.basename(o.path);
      for (const { identifier } of o.rules) {
        if (n === "mark") marked ||= identifier === "levi_mark";
        else hits.push({ file: names[Number(n)]!.replace(/[\p{Cc}\p{Cf}]+/gu, "?").slice(0, 200), rule: identifier.slice(0, 120) });
      }
    }
    if (!marked) return { ok: false, error: "it did not scan the files" };
    return { ok: true, files: names.length, compiled: names.filter((n) => files.get(n)!.includes(0)).length, hits };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function yaraSignal(y: YaraResult): string | null {
  if (!y.ok || !y.hits.length) return null;
  const more = y.hits.length > 5 ? ` and ${y.hits.length - 5} more` : "";
  return `YARA: looks like known malware: ${y.hits
    .slice(0, 5)
    .map((h) => `${h.file} (${h.rule})`)
    .join(", ")}${more}`;
}
