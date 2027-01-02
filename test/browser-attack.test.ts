import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { sandboxUnavailable } from "../src/agents/sandbox.js";
import { findBrowser } from "../src/browser/chrome.js";
import { fix } from "../src/commands/fix.js";
import { agents } from "./agents.js";
import { APP, json, project, SAFE, VULN, XSS } from "./browser-world.js";
import { capture, git, isolate, programs, sarif } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./browser-world.js")).browserExec(await orig()));
isolate();
const ready = !(await sandboxUnavailable()) && !!(await findBrowser());

/** Stops the handler of the first exploit, and no other. */
const WEAK = APP('q1.replace(/onerror/g, "")');
const AROUND = { ...XSS, exploit: { ...XSS.exploit, steps: [{ do: "open", path: "/search?q=%3Csvg%20onload=%22alert('{{marker}}')%22%3E" }] } };

beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  programs.clear();
});

describe.runIf(ready)("attacking a patch in a real browser", () => {
  it.each([
    ["rejects a patch that another exploit gets past", WEAK, AROUND, 1, "got past a patch in a browser"],
    ["keeps a patch without a way around it", SAFE, { testable: false, why: "everything is escaped" }, 0, "could show none in a browser"],
    ["keeps a patch with a way around it that is only argued", SAFE, { testable: false, why: "no page", suspected: "the mail template" }, 0, "could not be shown: the mail template"],
  ])(
    "%s",
    async (_name, patch, attack, code, says) => {
      const { root, state } = await project(VULN, "high");
      programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "server.js"), "utf8") === VULN ? [{ ruleId: "xss", file: "server.js", line: 5, severity: "8.0" }] : []));
      const asked: string[] = [];
      agents({
        codex: (t) => {
          if (t.role !== "browser") return (writeFileSync(path.join(t.ctx.root, "server.js"), patch), "<status>fixed</status>");
          if (!t.prompt.includes("earlier exploits")) return json(XSS);
          return (asked.push(t.prompt), json(attack));
        },
      });
      expect(await fix(root, {})).toBe(code);
      expect(asked).toHaveLength(1);
      expect(asked[0]).toContain("onerror"); // the exploit it stops
      expect(asked[0]).toContain("-  s.end(u.pathname"); // and the change
      const file = readdirSync(state.reportsDir).find((f) => f.startsWith("fix-"))!;
      expect(readFileSync(path.join(state.reportsDir, file), "utf8")).toContain(says);
      const branch = git(root, "branch", "--list", "levi/fix-*", "--format=%(refname:short)");
      if (code) expect(branch).toBe("");
      else {
        const message = git(root, "log", "-1", "--format=%B", branch);
        expect(message).toContain("\nAttack: an agent ");
        expect(message).not.toContain("mail template");
      }
    },
    60_000,
  );
});
