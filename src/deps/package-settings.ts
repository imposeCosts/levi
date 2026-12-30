import { existsSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { Finding } from "../config/schema.js";
import { npmrc, packageManagerFindings } from "../detect/package-managers.js";
import { inProject } from "../agents/project-box.js";
import { commitAll } from "../git/worktree.js";
import { isIgnored } from "../util/gitignore.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";

/**
 * Deterministic fixes for missing package-manager protections (`ci.packages.*`). A fix agent may
 * not touch these files, so levi adds the one line itself. It only adds what is missing: a setting
 * somebody weakened on purpose is theirs to change back.
 */

interface Setting {
  file: string;
  key: string;
  value: string | number | boolean;
  /** Lockfiles, and what in them would no longer install with this setting. */
  breaks?: { locks: string[]; re: RegExp; what: string };
}

const SETTINGS: Record<string, Setting> = {
  "pnpm release-age": { file: "pnpm-workspace.yaml", key: "minimumReleaseAge", value: 10080 },
  "pnpm install-scripts": { file: "pnpm-workspace.yaml", key: "strictDepBuilds", value: true },
  "pnpm git-dependencies": {
    file: "pnpm-workspace.yaml",
    key: "blockExoticSubdeps",
    value: true,
    breaks: { locks: ["pnpm-lock.yaml"], re: /\btype: git\b|\btarball: ['"]?(https?|file):/, what: "git or tarball packages" },
  },
  "npm release-age": { file: ".npmrc", key: "min-release-age", value: 7 },
  "npm git-dependencies": {
    file: ".npmrc",
    key: "allow-git",
    value: "none",
    breaks: { locks: ["package-lock.json", "npm-shrinkwrap.json"], re: /"resolved":\s*"(git|github:)/, what: "git packages" },
  },
  "yarn release-age": { file: ".yarnrc.yml", key: "npmMinimalAgeGate", value: "7d" },
};

/** "pnpm release-age", from the rule and the package manager in the title. */
const kindOf = (f: Pick<Finding, "ruleId" | "title">): string => `${/\((\w+)\)$/.exec(f.title)?.[1] ?? "?"} ${f.ruleId.replace("ci.packages.", "")}`;
const settingOf = (f: Pick<Finding, "ruleId" | "title">): Setting | undefined => {
  const k = kindOf(f);
  return f.ruleId.startsWith("ci.packages.") && Object.hasOwn(SETTINGS, k) ? SETTINGS[k] : undefined;
};

/** Whether levi can add the setting this finding misses. */
export const isPackageSetting = (f: Pick<Finding, "ruleId" | "title" | "file">): boolean => !!f.file && !!settingOf(f);

/** The text with one more setting at the end, or null when it does not end up as exactly that. */
export function addSetting(text: string, s: { file: string; key: string; value: string | number | boolean }): string | null {
  const nl = text.includes("\r\n") ? "\r\n" : "\n";
  const gap = !text || text.endsWith("\n") ? "" : nl;
  if (s.file === ".npmrc") {
    if (npmrc(text).has(s.key)) return null;
    // npm reads "[section]" lines too: a key after one would belong to it.
    return /^\s*\[/m.test(text) ? null : `${text}${gap}${s.key}=${s.value}${nl}`;
  }
  const out = `${text}${gap}${s.key}: ${s.value}${nl}`;
  try {
    const before = (YAML.parse(text) ?? {}) as Record<string, unknown>;
    if (typeof before !== "object" || Array.isArray(before) || s.key in before) return null;
    return JSON.stringify(YAML.parse(out)) === JSON.stringify({ ...before, [s.key]: s.value }) ? out : null;
  } catch {
    return null;
  }
}

/**
 * pnpm applies the waiting period to what is locked already: a package younger than that would stop every
 * install. Asks pnpm itself; this reads the registry, installs nothing and skips the repository's own hooks.
 */
async function tooNew(cwd: string): Promise<{ packages: string[]; unchecked?: string }> {
  let out: string;
  try {
    const r = await inProject(cwd, ["pnpm", "install", "--frozen-lockfile", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile"], { timeoutMs: 3 * 60_000 });
    if (r.exitCode === 0) return { packages: [] };
    out = `${r.stderr}\n${r.stdout}`;
  } catch (e) {
    out = (e as Error).message;
  }
  const packages = [...out.matchAll(/(@?[\w./-]+@[\w.+-]+) was published at \S+ within the minimumReleaseAge/g)].map((m) => m[1]!);
  return { packages, unchecked: out.trim().split("\n")[0]!.slice(0, 100) || "pnpm failed" };
}

/** Add the settings these findings miss, in one commit. A setting counts only when levi's own check agrees afterwards. */
export async function fixPackageSettings(wt: string, findings: Array<Pick<Finding, "ruleId" | "title" | "file">>, commitDetails = true): Promise<{ commits: number; failed: number; notes: string[] }> {
  const notes: string[] = [];
  const did: string[] = [];
  const open = (f: Pick<Finding, "ruleId" | "title">, dir: string) => packageManagerFindings(wt).some((x) => x.ruleId === f.ruleId && x.title === f.title && path.posix.dirname(x.file!) === dir);
  for (const f of findings) {
    const s = settingOf(f)!;
    const dir = path.posix.dirname(f.file!);
    const file = path.posix.join(dir, s.file);
    const byHand = (why: string) => notes.push(`${file}: ${s.key} left for you (${why})`);
    const lock = s.breaks?.locks.map((l) => path.join(wt, dir, l)).find((l) => existsSync(l));
    if (lock && s.breaks!.re.test(readFileSync(lock, "utf8"))) {
      byHand(`the lockfile has ${s.breaks!.what}, which would no longer install`);
      continue;
    }
    if (isIgnored(wt, file)) {
      byHand("the file is in .gitignore, so a commit cannot hold it");
      continue;
    }
    let abs: string;
    let before: string | null;
    try {
      abs = confineWrite(wt, file);
      before = existsSync(abs) ? readFileSync(abs, "utf8") : null;
    } catch (e) {
      byHand((e as Error).message);
      continue;
    }
    const after = addSetting(before ?? "", s);
    if (after === null) {
      byHand("it is set already, or the file has a form levi does not edit");
      continue;
    }
    writeFileNoFollow(abs, after, { create: before === null });
    const undo = (why: string) => {
      if (before === null) rmSync(abs);
      else writeFileNoFollow(abs, before);
      byHand(why);
    };
    if (open(f, dir)) {
      undo("levi's check still reports it after the change");
      continue;
    }
    if (s.key === "minimumReleaseAge") {
      const { packages, unchecked } = await tooNew(path.join(wt, dir));
      if (packages.length) {
        undo(
          `installs would fail: ${packages.slice(0, 5).join(", ")}${packages.length > 5 ? ` and ${packages.length - 5} more` : ""} in the lockfile is younger than 7 days. Run levi again when it is older, or list it in minimumReleaseAgeExclude`,
        );
        continue;
      }
      if (unchecked) notes.push(`${file}: not checked with pnpm (${unchecked}), so run an install before you merge`);
    }
    did.push(`${file}: ${s.key} = ${s.value}`);
  }
  if (did.length)
    await commitAll(
      wt,
      `build: harden package manager settings\n\n${did.map((d) => `- ${d}`).join("\n")}\n\nDeterministic fix by levi secure --apply. Run an install to check it.`,
      commitDetails ? {} : null,
    );
  return { commits: did.length ? 1 : 0, failed: findings.length - did.length, notes: [...did.map((d) => `added ${d}`), ...notes] };
}
