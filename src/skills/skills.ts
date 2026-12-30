import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { confine } from "../util/paths.js";
import { type Skill, skillsIn } from "./read.js";
import { trailofbitsSkills } from "./trailofbits.js";

/**
 * Shipped with levi in skills/: a copy of github.com/opengrep/skills (MIT, see its LICENSE) at commit
 * bfbc2419225e8884a343c312b2d3b05c2106fa45. Agents read it as text; levi runs nothing in it.
 */
const BUNDLED = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "skills");

const off = () => /^(0|off|false)$/i.test(process.env.LEVI_SKILLS ?? "");

/** levi's bundled skills, and Trail of Bits' when they are installed. None with LEVI_SKILLS=off. */
export function listSkills(): Skill[] {
  if (off()) return [];
  return [...skillsIn(BUNDLED, "opengrep"), ...trailofbitsSkills()].sort((a, b) => a.name.localeCompare(b.name));
}

/** The dependency agent gets them only with Trail of Bits' skills: the one levi ships is about searching code. */
export const skillsInstalled = (role?: string) => (role === "deps" ? listSkills().some((s) => !s.name.startsWith("opengrep:")) : listSkills().length > 0);

/** One text file of a skill, confined to the skill's own directory. */
export function readSkill(name: string, file = "SKILL.md"): string {
  const skill = listSkills().find((s) => s.name === name);
  if (!skill) throw new Error(`no skill named ${name}; see list_skills`);
  const abs = confine(skill.dir, file);
  const st = statSync(abs);
  if (!st.isFile() || st.size > 200_000) throw new Error(`${file} is not a readable text file`);
  return readFileSync(abs, "utf8");
}
