import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { z } from "zod";

/**
 * Which long levi command runs for a project, and how the last one ended. Kept outside the project: a
 * repository could otherwise bring such a file along, and the first `levi init` has no .levi/ yet.
 */
const Run = z.object({ pid: z.number().int().positive(), command: z.string().regex(/^[a-z-]{1,30}$/), started: z.number(), exit: z.number().int().optional() });
export type Run = z.infer<typeof Run>;

/** Longer than any run takes: after this a process with the same number is another program. */
const MAX_MS = 24 * 3_600_000;

function fileFor(root: string): string {
  let real = path.resolve(root);
  try {
    real = realpathSync(real);
  } catch {
    /* as given */
  }
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "levi", "running", `${createHash("sha256").update(real).digest("hex").slice(0, 32)}.json`);
}

function save(root: string, r: Run): void {
  try {
    const f = fileFor(root);
    mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    writeFileSync(f, JSON.stringify(r), { mode: 0o600 });
  } catch {
    /* only `levi next` needs it */
  }
}

/** Note that this process works on the project. Call the result with the exit code at the end. */
export function markRunning(root: string, command: string): (exit: number) => void {
  const me: Run = { pid: process.pid, command, started: Date.now() };
  save(root, me);
  return (exit) => {
    if (lastRun(root)?.pid === me.pid) save(root, { ...me, exit });
  };
}

export function lastRun(root: string): (Run & { alive: boolean }) | null {
  try {
    const r = Run.parse(JSON.parse(readFileSync(fileFor(root), "utf8")));
    return { ...r, alive: r.exit === undefined && Date.now() - r.started < MAX_MS && isAlive(r.pid) };
  } catch {
    return null;
  }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}
