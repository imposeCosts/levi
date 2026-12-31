import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { sandboxUnavailable } from "../src/agents/sandbox.js";
import { findBrowser } from "../src/browser/chrome.js";
import { fix } from "../src/commands/fix.js";
import { agents } from "./agents.js";
import { BROKEN, json, NARROW, project, SAFE, VULN, XSS } from "./browser-world.js";
import { capture, git, isolate, programs, sarif } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./browser-world.js")).browserExec(await orig()));
isolate();
const ready = !(await sandboxUnavailable()) && !!(await findBrowser());

beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  programs.clear();
});

describe.runIf(ready)("a fix, with a real browser and sandbox", () => {
  it.each([
    ["the exploit worked before the patch and fails with it", SAFE, 0],
    ["the exploit still works with your change", NARROW, 1],
    ["normal use of the page no longer works", BROKEN, 1],
    ["could not be checked in a browser, which worked before", "process.exit(1)\n", 1],
  ])(
    "%s",
    async (says, patch, code) => {
      const { root, state } = await project();
      programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "server.js"), "utf8") === VULN ? [{ ruleId: "xss", file: "server.js", line: 5, severity: "8.0" }] : []));
      agents({ codex: (t) => (t.role === "browser" ? json(XSS) : (writeFileSync(path.join(t.ctx.root, "server.js"), patch), "<status>fixed</status><rationale>r</rationale>")) });
      expect(await fix(root, {})).toBe(code);
      expect(
        readFileSync(
          path.join(
            state.reportsDir,
            readdirSync(state.reportsDir).find((f) => f.startsWith("fix-"))!,
          ),
          "utf8",
        ),
      ).toContain(says);
      const branch = git(root, "branch", "--list", "levi/fix-*", "--format=%(refname:short)");
      if (code === 0) expect(git(root, "log", "-1", "--format=%B", branch)).toContain(`Browser: ${says}`);
      else expect(branch).toBe("");
    },
    60_000,
  );
});
