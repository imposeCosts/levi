import os from "node:os";
import path from "node:path";
import { installPinned } from "../util/pinned.js";
import { type Skill, skillsIn, subdirs } from "./read.js";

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

export async function installSkills(repo = TOB_REPO, commit = TOB_COMMIT): Promise<number> {
  await installPinned(repo, commit, skillsHome());
  return trailofbitsSkills().length;
}

/** plugins/<plugin>/skills/<skill>/SKILL.md, named "<plugin>:<skill>". */
export function trailofbitsSkills(): Skill[] {
  const plugins = path.join(installDir(), "plugins");
  return subdirs(plugins).flatMap((plugin) => skillsIn(path.join(plugins, plugin, "skills"), plugin));
}
