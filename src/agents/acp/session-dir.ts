import { mkdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * An empty directory outside every project, for agents that need no files of their own. Agents read
 * the settings of the directory they run in (hooks, MCP servers, permissions), whatever they are
 * told, so that must never be the repository. Always the same one: Claude Code files its sessions by directory.
 */
export function sessionDir(): string {
  const base = process.env.XDG_CACHE_HOME;
  const dir = path.join(base && path.isAbsolute(base) ? base : path.join(os.homedir(), ".cache"), "levi", "acp-session");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}
