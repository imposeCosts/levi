import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";

export interface Skill {
  name: string;
  description: string;
  dir: string;
}

export const subdirs = (dir: string) =>
  existsSync(dir)
    ? readdirSync(dir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
    : [];

/** The <skill>/SKILL.md files in a folder, named "<source>:<skill>". */
export function skillsIn(folder: string, source: string): Skill[] {
  const out: Skill[] = [];
  for (const skill of subdirs(folder)) {
    const dir = path.join(folder, skill);
    const file = path.join(dir, "SKILL.md");
    if (!existsSync(file)) continue;
    let description = "";
    try {
      const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(readFileSync(file, "utf8"))?.[1];
      description = String((YAML.parse(front ?? "") as { description?: unknown } | null)?.description ?? "");
    } catch {
      /* unreadable front matter: listed without a description */
    }
    out.push({ name: `${source}:${skill}`, description: description.replace(/\s+/g, " ").trim().slice(0, 200), dir });
  }
  return out;
}
