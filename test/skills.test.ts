import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { listSkills, readSkill } from "../src/skills/skills.js";
import { installSkills, skillsHome, TOB_COMMIT } from "../src/skills/trailofbits.js";
import { toolsFor } from "../src/tools/registry.js";

describe("skills", () => {
  it("installs a pinned commit, lists it and stays inside the skill", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-skills-"));
    const repo = path.join(tmp, "repo");
    const dir = path.join(repo, "plugins/demo/skills/audit");
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, "SKILL.md"), "---\ndescription: Audit things\n---\nbody\n");
    const git = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...a], { cwd: repo, encoding: "utf8" });
    git("init", "-q");
    git("add", ".");
    git("commit", "-qm", "x");
    const commit = git("rev-parse", "HEAD").trim();

    const before = process.env.XDG_DATA_HOME;
    process.env.XDG_DATA_HOME = path.join(tmp, "data");
    delete process.env.LEVI_SKILLS;
    try {
      // The skill levi ships is always there; the switch hides it, too.
      expect(listSkills().map((s) => s.name)).toEqual(["opengrep:opengrep"]);
      expect(readSkill("opengrep:opengrep")).toContain("# Opengrep Static Analysis");
      expect(readSkill("opengrep:opengrep", "LICENSE")).toContain("MIT License");
      process.env.LEVI_SKILLS = "off";
      expect(toolsFor("chat").map((t) => t.name)).not.toContain("read_skill");
      delete process.env.LEVI_SKILLS;
      // The dependency agent has no use for the skill levi ships.
      expect(toolsFor("deps").map((t) => t.name)).not.toContain("read_skill");
      await installSkills(repo, commit);
      // Only the pinned commit's directory counts.
      expect(listSkills()).toHaveLength(1);
      execFileSync("mv", [path.join(skillsHome(), commit), path.join(skillsHome(), TOB_COMMIT)]);
      expect(listSkills().map((s) => [s.name, s.description])[0]).toEqual(["demo:audit", "Audit things"]);
      expect(readSkill("demo:audit")).toContain("body");
      expect(() => readSkill("demo:audit", "../../../../../../etc/hostname")).toThrow();
      expect(toolsFor("chat").map((t) => t.name)).toContain("read_skill");
      expect(toolsFor("deps").map((t) => t.name)).toEqual(expect.arrayContaining(["list_skills", "read_skill"]));
      for (const role of ["test", "malware"] as const) expect(toolsFor(role).map((t) => t.name)).not.toContain("read_skill");
      process.env.LEVI_SKILLS = "off";
      expect(toolsFor("deps").map((t) => t.name)).not.toContain("read_skill");
      delete process.env.LEVI_SKILLS;
    } finally {
      if (before === undefined) delete process.env.XDG_DATA_HOME;
      else process.env.XDG_DATA_HOME = before;
      process.env.LEVI_SKILLS = "off";
    }
  });
});
