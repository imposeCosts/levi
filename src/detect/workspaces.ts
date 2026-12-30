import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { ignoredPaths } from "../util/gitignore.js";

/**
 * Monorepo workspaces: pnpm, npm/yarn/bun workspaces, go.work and Cargo workspaces. Each package
 * gets its own test command, so a fix in packages/api runs that package's tests instead of the
 * whole repository's (faster, and not blocked by an unrelated broken package). Commands are built
 * by levi from what it detected, never read from the repository.
 */

export interface Workspace {
  /** Directory relative to the root, forward slashes. */
  dir: string;
  kind: "npm" | "go" | "cargo";
  /** Package name where the tool needs it (npm name, crate name). */
  name?: string;
  hasTests: boolean;
}

const read = (f: string) => {
  try {
    return readFileSync(f, "utf8");
  } catch {
    return null;
  }
};

/** Expand "packages/*", "apps/web", "crates/**" (one level for **) into existing directories. */
export function expandGlobs(root: string, patterns: string[]): string[] {
  const out = new Set<string>();
  for (const raw of patterns) {
    if (raw.startsWith("!")) continue;
    const p = raw.replace(/^\.\//, "").replace(/\/+$/, "");
    if (p.includes("..") || path.isAbsolute(p)) continue;
    const star = p.search(/\*/);
    if (star < 0) {
      if (existsSync(path.join(root, p)) && statSync(path.join(root, p)).isDirectory()) out.add(p);
      continue;
    }
    const parent = p.slice(0, p.lastIndexOf("/", star) + 1).replace(/\/$/, "");
    const abs = path.join(root, parent);
    if (!existsSync(abs)) continue;
    for (const d of readdirSync(abs, { withFileTypes: true })) {
      if (d.isDirectory() && !d.name.startsWith(".") && d.name !== "node_modules") out.add(parent ? `${parent}/${d.name}` : d.name);
    }
  }
  const ignored = ignoredPaths(root, [...out]);
  return [...out].filter((d) => !ignored.has(d)).sort();
}

export function detectWorkspaces(root: string): Workspace[] {
  const out: Workspace[] = [];
  // npm family
  let patterns: string[] = [];
  const pnpm = read(path.join(root, "pnpm-workspace.yaml"));
  if (pnpm) {
    const block = /^packages:\s*\n((?:\s+-.*\n?)+)/m.exec(pnpm)?.[1] ?? "";
    patterns = [...block.matchAll(/-\s*["']?([^"'\n#]+?)["']?\s*(?:#.*)?$/gm)].map((m) => m[1]!.trim());
  } else {
    try {
      const pkg = JSON.parse(read(path.join(root, "package.json")) ?? "{}") as { workspaces?: string[] | { packages?: string[] } };
      patterns = Array.isArray(pkg.workspaces) ? pkg.workspaces : (pkg.workspaces?.packages ?? []);
    } catch {
      /* not JSON */
    }
  }
  for (const dir of expandGlobs(root, patterns)) {
    try {
      const pkg = JSON.parse(read(path.join(root, dir, "package.json")) ?? "") as { name?: string; scripts?: Record<string, string> };
      const t = pkg.scripts?.test;
      out.push({ dir, kind: "npm", name: pkg.name, hasTests: !!t && !/no test specified/.test(t) });
    } catch {
      /* not a package */
    }
  }
  // go.work
  const gowork = read(path.join(root, "go.work"));
  if (gowork) {
    const dirs = [...(/use\s*\(([\s\S]*?)\)/.exec(gowork)?.[1] ?? "").matchAll(/^\s*(\S+)/gm)].map((m) => m[1]!);
    for (const m of gowork.matchAll(/^use\s+([^\s(]+)/gm)) dirs.push(m[1]!);
    for (const dir of expandGlobs(root, dirs)) if (dir !== "." && existsSync(path.join(root, dir, "go.mod"))) out.push({ dir, kind: "go", hasTests: true });
  }
  // Cargo workspace
  const cargo = read(path.join(root, "Cargo.toml"));
  const members = cargo ? /^\[workspace\][\s\S]*?members\s*=\s*\[([\s\S]*?)\]/m.exec(cargo)?.[1] : undefined;
  if (members) {
    for (const dir of expandGlobs(
      root,
      [...members.matchAll(/["']([^"']+)["']/g)].map((m) => m[1]!),
    )) {
      const name = /^\[package\][\s\S]*?^name\s*=\s*["']([^"']+)["']/m.exec(read(path.join(root, dir, "Cargo.toml")) ?? "")?.[1];
      if (name) out.push({ dir, kind: "cargo", name, hasTests: true });
    }
  }
  return out;
}

/** The workspace a file belongs to (the deepest match), or null. */
export function workspaceOf(workspaces: Workspace[], file: string): Workspace | null {
  const f = file.replace(/\\/g, "/").replace(/^\.\//, "");
  return workspaces.filter((w) => f === w.dir || f.startsWith(`${w.dir}/`)).sort((a, b) => b.dir.length - a.dir.length)[0] ?? null;
}

/** Test command for one workspace package, or null to use the whole suite. */
export function workspaceTestCommand(w: Workspace, packageManagers: string[]): string[] | null {
  if (!w.hasTests) return null;
  switch (w.kind) {
    case "npm": {
      const pms = new Set(packageManagers);
      if (pms.has("pnpm")) return ["pnpm", "--filter", `./${w.dir}`, "test"];
      if (pms.has("yarn") && w.name) return ["yarn", "workspace", w.name, "test"];
      if (pms.has("bun")) return ["bun", "--filter", `./${w.dir}`, "test"];
      return ["npm", "test", "--workspace", w.dir];
    }
    case "go":
      return ["go", "test", `./${w.dir}/...`];
    case "cargo":
      return w.name ? ["cargo", "test", "-p", w.name] : null;
  }
}
