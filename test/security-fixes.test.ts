// Regression tests for security fixes: symlink writes (H-1), Gate 2 moved findings (H-3), Claude Code repo settings (H-4),
// unparseable lockfiles (M-1), env stripping (M-5) and suppression expiry (L-2).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { claudeCodeArgs } from "../src/agents/claude-code.js";
import { stillReported } from "../src/commands/fix.js";
import { Config, DepPolicy, type Finding, Suppressions } from "../src/config/schema.js";
import { readLockfilesChecked } from "../src/deps/lockfile.js";
import { callTool, toolsFor } from "../src/tools/registry.js";
import { isSuppressed } from "../src/triage/ledger.js";
import { strippedEnv } from "../src/util/exec.js";
import { confine, confineWrite } from "../src/util/paths.js";

describe("H-1: agent writes never follow a symlink", () => {
  const base = mkdtempSync(path.join(os.tmpdir(), "levi-h1-"));
  const root = path.join(base, "repo");
  const outside = path.join(base, "outside");
  mkdirSync(path.join(root, "src"), { recursive: true });
  mkdirSync(outside);
  writeFileSync(path.join(root, "README.md"), "original\n");
  writeFileSync(path.join(root, "src", "a.js"), "let x = 1;\n");
  symlinkSync(path.join(outside, "pwned.txt"), path.join(root, "innocent.txt")); // dangling, points outside
  symlinkSync(path.join(outside, "pwned.test.js"), path.join(root, "src", "evil.test.js")); // dangling, looks like a test
  symlinkSync("README.md", path.join(root, "link-to-readme.txt")); // points inside
  symlinkSync(path.join(outside, "nodir"), path.join(root, "ghost")); // dangling directory link
  execFileSync("git", ["init", "-q"], { cwd: root });

  const ctx = { root, cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".git") };
  const tool = (name: string) =>
    toolsFor("fix")
      .concat(toolsFor("test"))
      .find((t) => t.name === name)!;
  const edit = (p: string, old_text: string, new_text: string) => callTool(ctx, tool("edit_file"), { path: p, old_text, new_text });

  it("refuses to create a file through a dangling link, and nothing appears outside", async () => {
    const r = await edit("innocent.txt", "", "PWNED");
    expect(r.isError).toBe(true);
    expect(r.text).toMatch(/symlink/);
    expect(existsSync(path.join(outside, "pwned.txt"))).toBe(false);
  });

  it("refuses the same through write_test_file", async () => {
    const r = await callTool(ctx, tool("write_test_file"), { path: "src/evil.test.js", old_text: "", new_text: "PWNED" });
    expect(r.isError).toBe(true);
    expect(existsSync(path.join(outside, "pwned.test.js"))).toBe(false);
  });

  it("refuses a link inside the project and a dangling directory link", async () => {
    expect((await edit("link-to-readme.txt", "original", "changed")).isError).toBe(true);
    expect(readFileSync(path.join(root, "README.md"), "utf8")).toBe("original\n");
    expect((await edit("ghost/x.txt", "", "x")).isError).toBe(true);
    expect(existsSync(path.join(outside, "nodir"))).toBe(false);
  });

  it("still creates and edits ordinary files", async () => {
    expect((await edit("src/a.js", "let x = 1;", "const x = 1;")).isError).toBe(false);
    expect(readFileSync(path.join(root, "src", "a.js"), "utf8")).toBe("const x = 1;\n");
    expect((await edit("src/new/b.js", "", "b\n")).isError).toBe(false);
    expect(readFileSync(path.join(root, "src", "new", "b.js"), "utf8")).toBe("b\n");
  });

  it("keeps names that only start with two dots inside the root", () => {
    expect(confine(root, "..foo")).toMatch(/\.\.foo$/);
    expect(confineWrite(root, "..foo")).toMatch(/\.\.foo$/);
    expect(() => confineWrite(root, "../outside/x")).toThrow(/escapes/);
  });
});

describe("H-4: Claude Code ignores the repository's own settings", () => {
  it("loads user settings only, so repo hooks never run", () => {
    for (const locked of [true, false]) {
      const args = claudeCodeArgs({ prompt: "p", system: "s", mcpFile: "/m.json", tools: ["mcp__levi__read_file"], maxTurns: 5, locked, edits: false });
      expect(args[args.indexOf("--setting-sources") + 1]).toBe("user");
      expect(args).toContain("--strict-mcp-config");
    }
  });
});

describe("H-3: Gate 2 sees a finding that only moved", () => {
  const f = { fingerprint: "opengrep:aaa", ruleId: "r.sqli", file: "src/db.js", line: 10 };
  it("matches the same fingerprint anywhere in the file", () => {
    const moved = { fingerprint: "opengrep:aaa", ruleId: "r.sqli", file: "src/db.js", line: 40 };
    expect(stillReported(f, [moved])).toBe(moved);
  });
  it("falls back to the same rule within 15 lines", () => {
    const reworded = { fingerprint: "opengrep:bbb", ruleId: "r.sqli", file: "src/db.js", line: 20 };
    expect(stillReported(f, [reworded])).toBe(reworded);
  });
  it("does not match elsewhere or further away with new code", () => {
    expect(stillReported(f, [{ fingerprint: "opengrep:bbb", ruleId: "r.sqli", file: "src/db.js", line: 40 }])).toBeUndefined();
    expect(stillReported(f, [{ fingerprint: "opengrep:aaa", ruleId: "r.sqli", file: "src/other.js", line: 10 }])).toBeUndefined();
  });
});

describe("M-1: an unreadable lockfile is reported, not read as empty", () => {
  it("lists parse errors", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "levi-m1-"));
    writeFileSync(path.join(dir, "package-lock.json"), "{ truncated");
    const r = readLockfilesChecked(dir);
    expect(r.packages).toEqual([]);
    expect(r.errors.map((e) => e.file)).toEqual(["package-lock.json"]);
    writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a": { version: "1.0.0" } } }));
    expect(readLockfilesChecked(dir)).toEqual({ packages: [{ ecosystem: "npm", name: "a", version: "1.0.0" }], errors: [] });
  });
});

describe("M-5: child processes do not get keys or the ssh agent", () => {
  it("strips generic key, credential and agent variables", () => {
    const env = strippedEnv([], {
      PATH: "/bin",
      HOME: "/h",
      LANG: "C",
      CURSOR_API_KEY: "1",
      OPENROUTER_API_KEY: "2",
      STRIPE_SECRET_KEY: "3",
      SSH_AUTH_SOCK: "/run/agent",
      GOOGLE_APPLICATION_CREDENTIALS: "/k.json",
      AWS_PROFILE: "prod",
      npm_config__authToken: "4",
      django_secret_key: "5",
      GPG_PASSPHRASE: "6",
    });
    expect(env).toEqual({ PATH: "/bin", HOME: "/h", LANG: "C" });
  });
  it("keeps what a call asks for", () => {
    expect(strippedEnv(["SSH_AUTH_SOCK"], { SSH_AUTH_SOCK: "/run/agent" })).toEqual({ SSH_AUTH_SOCK: "/run/agent" });
  });
});

describe("L-2: a suppression with an invalid expiry has expired", () => {
  const f = { tool: "opengrep", ruleId: "r", file: "src/a.ts", fingerprint: "x", severity: "high" } as unknown as Finding;
  const sup = (expires?: string) => Suppressions.parse({ suppressions: [{ match: "path:src/**", reason: "r", owner: "me", expires }] });
  const now = new Date("2026-12-22");
  it("treats a typo as expired", () => {
    expect(isSuppressed(f, sup("2025-13-45"), now)).toBeNull();
    expect(isSuppressed(f, sup("soon"), now)).toBeNull();
  });
  it("still honours valid and missing expiries", () => {
    expect(isSuppressed(f, sup("2027-01-01"), now)).toMatch(/r/);
    expect(isSuppressed(f, sup(), now)).toMatch(/r/);
    expect(isSuppressed(f, sup("2026-01-01"), now)).toBeNull();
  });
});
