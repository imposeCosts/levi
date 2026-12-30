import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { run } from "../util/exec.js";
import { confine } from "../util/paths.js";

/**
 * Trail of Bits' security skills (CC BY-SA 4.0), fetched only when the user asks and never
 * shipped with levi. Agents read them as text; levi runs nothing from the repository.
 */
export const TOB_REPO = "https://github.com/trailofbits/skills";
/** Pinned: a skill is instructions to an agent, so a new version is taken deliberately. */
export const TOB_COMMIT = "c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5";
export const TOB_COMMIT_DATE = "2026-12-10";

export const skillsHome = () => path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share"), "levi", "skills", "trailofbits");
/** The commit is in the path, so changing the pin means installing again. */
const installDir = () => path.join(skillsHome(), TOB_COMMIT);

export const skillsInstalled = () => !/^(0|off|false)$/i.test(process.env.LEVI_SKILLS ?? "") && existsSync(path.join(installDir(), "plugins"));

export async function installSkills(repo = TOB_REPO, commit = TOB_COMMIT): Promise<number> {
  const dest = path.join(skillsHome(), commit);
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
  return listSkills().length;
}

export interface Skill {
  name: string;
  description: string;
  dir: string;
}

const subdirs = (dir: string) =>
  existsSync(dir)
    ? readdirSync(dir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
    : [];

/** plugins/<plugin>/skills/<skill>/SKILL.md, named "<plugin>:<skill>". */
export function listSkills(): Skill[] {
  const plugins = path.join(installDir(), "plugins");
  const out: Skill[] = [];
  for (const plugin of subdirs(plugins)) {
    for (const skill of subdirs(path.join(plugins, plugin, "skills"))) {
      const dir = path.join(plugins, plugin, "skills", skill);
      const file = path.join(dir, "SKILL.md");
      if (!existsSync(file)) continue;
      let description = "";
      try {
        const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(readFileSync(file, "utf8"))?.[1];
        description = String((YAML.parse(front ?? "") as { description?: unknown } | null)?.description ?? "");
      } catch {
        /* unreadable front matter: listed without a description */
      }
      out.push({ name: `${plugin}:${skill}`, description: description.replace(/\s+/g, " ").trim().slice(0, 200), dir });
    }
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/** One text file of a skill, confined to the skill's own directory. */
export function readSkill(name: string, file = "SKILL.md"): string {
  const skill = listSkills().find((s) => s.name === name);
  if (!skill) throw new Error(`no skill named ${name}; see list_skills`);
  const abs = confine(skill.dir, file);
  const st = statSync(abs);
  if (!st.isFile() || st.size > 200_000) throw new Error(`${file} is not a readable text file`);
  return readFileSync(abs, "utf8");
}
