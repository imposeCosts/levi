import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import path from "node:path";
import { inClone } from "../git/clones.js";
import type { Role } from "../tools/registry.js";
import { copyVisibleTree, ignoredEntries } from "../util/gitignore.js";
import type { AgentTask } from "./backend.js";
import type { SandboxMounts } from "./sandbox.js";

/** They read packages, skills and hooks that strangers wrote, some of them because they look malicious. */
const FOREIGN: Role[] = ["malware", "tooling"];
const EDITING: Role[] = ["fix", "test", "attack", "upgrade"];

/** Whether the role's task is to change files. levi checks afterwards which files it changed. */
export const mayEdit = (role: Role): boolean => EDITING.includes(role);

/**
 * Whether an agent program loses its own tools and gets only levi's. Yours to choose
 * (`agents.lockdown`) for your own projects. Always so for code you never chose to have here:
 * what the roles above read, and repositories that levi cloned.
 */
export const lockedDown = (task: Pick<AgentTask, "role" | "ctx" | "stateRoot">): boolean =>
  task.ctx.cfg.agents.lockdown || FOREIGN.includes(task.role) || inClone(task.ctx.root) || inClone(task.stateRoot);

/**
 * The project as an agent with its own tools may see it: what levi's tools would show, so without
 * ignored files (.env, local keys), .git and levi's own findings. For roles that only read, a copy.
 * Roles that edit work in a worktree, a fresh checkout; ignored files made there since are hidden.
 */
export function projectView(task: AgentTask): { view?: string; remove: () => void } {
  if (mayEdit(task.role)) return { remove: () => {} };
  mkdirSync(task.ctx.workDir, { recursive: true });
  const view = mkdtempSync(path.join(task.ctx.workDir, "view-"));
  copyVisibleTree(task.ctx.root, view);
  for (const d of ["private", ".work"]) rmSync(path.join(view, ".levi", d), { recursive: true, force: true });
  return { view, remove: () => rmSync(view, { recursive: true, force: true }) };
}

/** The working directory in the sandbox. A locked down agent reaches the project through levi's tools, so it sees none of it. */
export function mountsFor(task: AgentTask, cwd: string, scratch: string[] = []): SandboxMounts {
  if (lockedDown(task)) return { cwd, access: "hidden", scratch };
  if (mayEdit(task.role)) return { cwd, access: "write", scratch, hide: [path.join(cwd, ".git"), path.join(cwd, ".levi", "private"), ...ignoredEntries(cwd)] };
  if (!task.view) throw new Error("no view of the project for this agent");
  // The sandbox cannot make a place for these in a read-only directory.
  for (const d of scratch) if (d.startsWith(`${cwd}${path.sep}`)) mkdirSync(path.join(task.view, path.relative(cwd, d)), { recursive: true });
  return { cwd, access: "read", from: task.view, scratch };
}
