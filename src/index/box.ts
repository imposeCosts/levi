import { accessSync, constants, existsSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { bwrapArgs, sandboxUnavailable } from "../agents/sandbox.js";
import { run, type RunResult } from "../util/exec.js";

/**
 * CodeGraph and Joern read a hostile project with large parsers. They run in a sandbox without
 * network, with one directory of their own and an empty home. Without a sandbox they do not run.
 */

const found = new Map<string, string | null>();
/** A program on PATH. Synchronous, because the list of an agent's tools depends on it. */
export function onPath(name: string): string | null {
  const key = `${name}\0${process.env.PATH ?? ""}`;
  if (!found.has(key)) {
    const hit = (process.env.PATH ?? "")
      .split(path.delimiter)
      .filter((d) => path.isAbsolute(d))
      .map((d) => path.join(d, name))
      .find((f) => {
        try {
          accessSync(f, constants.X_OK);
          return true;
        } catch {
          return false;
        }
      });
    found.set(key, hit ?? null);
  }
  return found.get(key)!;
}

/** The directory a program was unpacked into, when that is a directory of its own. */
export function bundleOf(program: string): string | null {
  const dir = path.dirname(realpathSync(program));
  const root = path.basename(dir) === "bin" ? path.dirname(dir) : dir;
  const home = os.homedir();
  const shared = [home, path.join(home, ".local"), path.join(home, "bin"), "/", "/usr", "/usr/local", "/opt"];
  // Never a directory that holds the home directory or other programs' files.
  return shared.includes(root) || `${home}${path.sep}`.startsWith(`${root}${path.sep}`) ? null : root;
}

export async function boxed(
  program: string,
  args: string[],
  o: { dir: string; cwd?: string; timeoutMs: number; env?: Record<string, string>; readOnly?: boolean; allowRead?: string[] },
): Promise<RunResult> {
  const why = await sandboxUnavailable();
  if (why) throw new Error(`it runs only in a sandbox without network, and ${why}`);
  const bundle = bundleOf(program);
  const box = bwrapArgs(
    path.basename(program),
    program,
    { cwd: o.cwd ?? o.dir, access: o.readOnly ? "read" : "write", scratch: [o.dir] },
    { allowRead: [...(bundle && existsSync(bundle) ? [bundle] : []), ...(o.allowRead ?? [])] },
  );
  return run("bwrap", ["--unshare-net", ...box, ...args], { timeoutMs: o.timeoutMs, env: { DO_NOT_TRACK: "1", ...o.env } });
}
