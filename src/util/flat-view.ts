import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * A folder for an agent that has to read files written by somebody else. Agents load some files of
 * their working directory by themselves (CLAUDE.md, AGENTS.md, .claude/, .cursor/) and take them as
 * instructions, so nothing keeps its own name: every file becomes `0001__dist__index.js.txt`, side by
 * side. That also means no path from an archive reaches the file system, and no folder such as dist/
 * or node_modules/ is skipped. The folder is outside the project.
 */
export interface FlatView {
  dir: string;
  /** Name in the folder → what it was called. */
  names: Map<string, string>;
  /**
   * Random, and only in the index. An agent that cannot name it has not opened the folder (its tools did
   * not start, or it guessed), so its answer counts for nothing.
   */
  receipt: string;
  /** Not in the folder: not text, or too much of it. */
  left: string[];
  remove(): void;
}

const MAX_FILES = 3000;
const MAX_TOTAL = 30 * 1024 * 1024;
const LINE = 400;

/** Long lines (minified code) are cut into pieces: a line is the unit in which agents read and search. */
const wrap = (text: string) =>
  text
    .split("\n")
    .flatMap((l) => (l.length <= LINE ? [l] : l.match(new RegExp(`[\\s\\S]{1,${LINE}}`, "g"))!))
    .join("\n");

export function flatView(files: Iterable<[string, Buffer]>, note: (name: string) => string = () => ""): FlatView {
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-view-"));
  const names = new Map<string, string>();
  const left: string[] = [];
  let total = 0;
  const index: string[] = [];
  for (const [name, body] of files) {
    // Names come from the archive: one line, no control characters.
    const shown = name.replace(/[\p{Cc}\p{Cf}]+/gu, "?").slice(0, 300);
    if (body.includes(0) || names.size >= MAX_FILES || total + body.length > MAX_TOTAL) {
      left.push(shown);
      index.push(`(not here)  ${shown}  ${body.length} bytes, ${body.includes(0) ? "not text" : "over the limit"}${note(name)}`);
      continue;
    }
    total += body.length;
    const flat = `${String(names.size + 1).padStart(4, "0")}__${shown.replace(/[^\w.@-]+/g, "__").slice(-120)}.txt`;
    writeFileSync(path.join(dir, flat), wrap(body.toString("utf8")), { flag: "wx" });
    names.set(flat, shown);
    index.push(`${flat}  =  ${shown}  ${body.length} bytes${note(name)}`);
  }
  const receipt = randomBytes(6).toString("hex");
  writeFileSync(path.join(dir, "0000__INDEX.txt"), `receipt: ${receipt}\n${index.join("\n")}`, { flag: "wx" });
  return { dir, names, left, receipt, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Throws unless the answer carries the receipt. */
export function checkReceipt(v: FlatView, given: string): void {
  if (given.trim() !== v.receipt) throw new Error("the agent answered without opening the files");
}

/** What a file in the folder was called, for a name an agent gives back. Undefined: it made that up. */
export const originalName = (v: FlatView, given: unknown): string | undefined =>
  typeof given !== "string" ? undefined : (v.names.get(path.posix.basename(given)) ?? [...v.names.values()].find((n) => n === given));
