import { existsSync, mkdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Config } from "../src/config/schema.js";
import { rescanFiles, scanRepo } from "../src/scanners/run.js";
import { isolate, levi, repo } from "./support.js";

isolate();
const opengrep = (process.env.PATH ?? "").split(path.delimiter).some((d) => d && existsSync(path.join(d, "opengrep")));

// With the real scanner: whether it looks into levi's own, ignored folder is up to its rules for ignored files.
describe.runIf(opengrep)("scripts in PHP files, with opengrep", () => {
  it("are scanned and reported at their place in the PHP file", { timeout: 60_000 }, async () => {
    mkdirSync(path.join(os.homedir(), ".config"), { recursive: true }); // opengrep stops without it
    const root = repo({
      "page.php": '<?php\n$html = "\n<script>\n  document.write(\\"<b>\\" + location.hash);\n</script>";\n',
      ".gitignore": ".levi/\n",
      ".semgrepignore": ".levi/\nold/\n",
      "old/page.php": "<script>document.write(location.hash)</script>",
      "docs/page.php": "<script>document.write(location.hash)</script>",
      "docs/a.js": "document.write(location.hash)",
      "app/docs/a.js": "document.write(location.hash)",
    });
    const off = { secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false, kev: false };
    const cfg = Config.parse({ scanners: { ...off, sast: "opengrep", rules: ["builtin"] } });
    const work = levi(root).workDir;
    const full = await scanRepo(root, cfg, work);
    expect(full.skipped).toEqual([]);
    expect(full.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`).sort()).toEqual(["levi.js.dom-xss app/docs/a.js:1", "levi.js.dom-xss page.php:4"]);

    const again = await rescanFiles(root, cfg, work, ["page.php"]);
    expect(again.findings.map((f) => f.fingerprint)).toEqual(full.findings.filter((f) => f.file === "page.php").map((f) => f.fingerprint));
  });
});
