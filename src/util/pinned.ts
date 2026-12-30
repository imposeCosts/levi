import { mkdirSync, renameSync, rmSync } from "node:fs";
import path from "node:path";
import { run } from "./exec.js";

/**
 * A repository at one commit, without its history, in dir/<commit>. The commit is in the path, so
 * changing a pin means installing again. Nothing in the repository is run.
 */
export async function installPinned(repo: string, commit: string, dir: string): Promise<string> {
  const dest = path.join(dir, commit);
  const tmp = `${dest}.tmp`;
  rmSync(tmp, { recursive: true, force: true });
  mkdirSync(tmp, { recursive: true });
  // Fetching by commit id: git checks that what arrives is exactly that commit.
  const git = async (...args: string[]) => {
    const r = await run("git", ["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", ...args], { cwd: tmp, timeoutMs: 5 * 60_000 });
    if (r.exitCode !== 0) throw new Error(`git ${args[0]} failed: ${r.stderr.slice(-300)}`);
  };
  await git("init", "-q");
  await git("fetch", "-q", "--depth", "1", repo, commit);
  await git("checkout", "-q", "FETCH_HEAD");
  rmSync(path.join(tmp, ".git"), { recursive: true, force: true });
  rmSync(dest, { recursive: true, force: true });
  renameSync(tmp, dest);
  return dest;
}
