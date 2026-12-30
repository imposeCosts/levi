import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { Backend } from "../src/agents/backend.js";
import { Config, DepPolicy, type LedgerEntry } from "../src/config/schema.js";
import { callTool, toolsFor } from "../src/tools/registry.js";
import { failedForWrongReason, isTestPath } from "../src/testgen/paths.js";
import { sandboxUnavailable } from "../src/agents/sandbox.js";
import { builtinFor, runTests, testCommandFor } from "../src/testgen/run.js";
import { which } from "../src/util/exec.js";
import { writeRegressionTest } from "../src/testgen/writer.js";

const python = (await which("python3")) !== null;
const sandbox = (await sandboxUnavailable()) === null;

describe("test paths", () => {
  it("accepts test files across ecosystems", () => {
    for (const p of ["test/a.js", "src/__tests__/x.tsx", "pkg/foo_test.go", "tests/test_api.py", "api/x.spec.ts", "src/test/java/FooTest.java", "spec/a_spec.rb", "tests/Unit/FooTest.php"]) {
      expect(isTestPath(p), p).toBe(true);
    }
  });
  it("rejects code, manifests and state", () => {
    for (const p of ["src/server.js", "app/models.py", "main.go", "test/package.json", ".levi/config.yaml", "tests/node_modules/x/index.test.js", "latest.js"]) {
      expect(isTestPath(p), p).toBe(false);
    }
  });
  it("spots failures that come from loading, not asserting", () => {
    expect(failedForWrongReason("TypeError: server.isValidHost is not a function")).toBeTruthy();
    expect(failedForWrongReason("ModuleNotFoundError: No module named 'app.safe'")).toBeTruthy();
    expect(failedForWrongReason("AssertionError [ERR_ASSERTION]: Expected values to be strictly equal")).toBeNull();
  });
});

describe("test commands", () => {
  it("expands {files} or falls back to the suite", () => {
    const scoped = Config.parse({ fix: { testCommand: ["npm", "test"], regressionTests: { fileCommand: ["node", "--test", "{files}"] } } });
    expect(testCommandFor(scoped, ["test/a.js", "test/b.js"])).toEqual({ argv: ["node", "--test", "test/a.js", "test/b.js"], scoped: true });
    expect(testCommandFor(Config.parse({ fix: { testCommand: ["npm", "test"] } }), ["x"])).toEqual({ argv: ["npm", "test"], scoped: false });
    expect(testCommandFor(Config.parse({}), ["x"])).toBeNull();
  });
});

describe("test-writer tools", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "levi-tw-"));
  mkdirSync(path.join(root, "src"));
  writeFileSync(path.join(root, "src", "a.js"), "module.exports = 1;\n");
  const ctx = { root, cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: root };
  const writeTool = toolsFor("test").find((t) => t.name === "write_test_file")!;

  it("gives the test role a write tool that only writes tests, and no edit_file", () => {
    const names = toolsFor("test").map((t) => t.name);
    expect(names).toContain("write_test_file");
    expect(names).not.toContain("edit_file");
    // exposed over MCP even when built-in equivalents are hidden
    expect(toolsFor("test", { excludeBuiltinEquivalents: true }).map((t) => t.name)).toContain("write_test_file");
  });

  it("refuses non-test paths and escapes", async () => {
    expect((await callTool(ctx, writeTool, { path: "src/a.js", old_text: "1", new_text: "2" })).text).toMatch(/not a test file/);
    expect((await callTool(ctx, writeTool, { path: "../x.test.js", old_text: "", new_text: "x" })).isError).toBe(true);
    expect(readFileSync(path.join(root, "src", "a.js"), "utf8")).toBe("module.exports = 1;\n");
    expect((await callTool(ctx, writeTool, { path: "test/a.test.js", old_text: "", new_text: "ok" })).text).toBe("created test/a.test.js");
  });
});

// ---------------------------------------------------------------------------
// End-to-end: fail-before / pass-after with a scripted "agent" and node --test
// ---------------------------------------------------------------------------

const VULN = `exports.greet = (name) => "<p>" + name + "</p>";\n`;
const FIXED = `const esc = (s) => String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");\nexports.greet = (name) => "<p>" + esc(name) + "</p>";\n`;

function repo(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-rt-"));
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, stdio: "ignore" });
  git("init", "-q", "-b", "main");
  mkdirSync(path.join(dir, "src"));
  writeFileSync(path.join(dir, "src", "greet.js"), VULN);
  git("add", "-A");
  git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init");
  writeFileSync(path.join(dir, "src", "greet.js"), FIXED); // the fix agent's patch
  return dir;
}

/** A backend that "writes" whatever test files it is given, via the real tool. */
function scripted(tests: Array<Record<string, string>>): Backend & { calls: number } {
  const b = {
    name: "ollama" as const,
    calls: 0,
    unavailable: async () => null,
    async run(task: Parameters<Backend["run"]>[0]) {
      const files = tests[Math.min(b.calls++, tests.length - 1)]!;
      const tool = toolsFor("test").find((t) => t.name === "write_test_file")!;
      for (const [p, body] of Object.entries(files)) {
        const r = await callTool(task.ctx, tool, { path: p, old_text: "", new_text: body });
        if (r.isError) writeFileSync(path.join(task.ctx.root, p), body); // simulate a rogue backend writing directly
      }
      return { text: `<status>written</status><test_files>${Object.keys(files).join(",")}</test_files><asserts>escapes markup</asserts>`, backend: "ollama" as const };
    },
  };
  return b;
}

const finding = { fingerprint: "semgrep:x", tool: "semgrep", ruleId: "xss", file: "src/greet.js", line: 1, title: "XSS", cwe: ["CWE-79"] } as unknown as LedgerEntry;
const cfg = Config.parse({ fix: { regressionTests: { fileCommand: ["node", "--test", "{files}"], retries: 1 } } });

const GOOD = `const t = require("node:test"); const a = require("node:assert"); const { greet } = require("../src/greet");
t.test("escapes markup", () => { a.strictEqual(greet("<script>"), "<p>&#60;script&#62;</p>"); a.strictEqual(greet("bob"), "<p>bob</p>"); });\n`;
const USELESS = `const t = require("node:test"); const a = require("node:assert"); const { greet } = require("../src/greet");
t.test("greets", () => { a.strictEqual(greet("bob"), "<p>bob</p>"); });\n`;
const WRONG_REASON = `const t = require("node:test"); const a = require("node:assert"); const { esc } = require("../src/greet");
t.test("esc", () => { a.strictEqual(esc("<"), "&#60;"); });\n`;

async function runWriter(tests: Array<Record<string, string>>) {
  const dir = repo();
  const backend = scripted(tests);
  const ctx = { root: dir, cfg, depPolicy: DepPolicy.parse({}), workDir: path.join(dir, ".git") };
  const res = await writeRegressionTest(finding, { backend, ctx, stateRoot: dir, fixFiles: ["src/greet.js"], diff: "", suiteGreenOnHead: true });
  return { dir, res, backend };
}

describe("regression test verification", () => {
  it("keeps a test that fails on the vulnerable code and passes with the fix", async () => {
    const { dir, res } = await runWriter([{ "test/greet.test.js": GOOD }]);
    expect(res.status).toBe("verified");
    expect(res.files).toEqual(["test/greet.test.js"]);
    expect(readFileSync(path.join(dir, "src", "greet.js"), "utf8")).toBe(FIXED); // fix restored
  }, 60_000);

  it("rejects a test that also passes on the vulnerable code, then accepts the retry", async () => {
    const { res, backend } = await runWriter([{ "test/greet.test.js": USELESS }, { "test/greet2.test.js": GOOD }]);
    expect(backend.calls).toBe(2);
    expect(res.status).toBe("verified");
    expect(res.files).toEqual(["test/greet2.test.js"]);
  }, 60_000);

  it("rejects tests that only fail because they import code the patch added", async () => {
    const { dir, res } = await runWriter([{ "test/esc.test.js": WRONG_REASON }]);
    expect(res.status).toBe("unverified");
    expect(res.detail).toMatch(/does not detect|cannot load|fails with the patch/);
    expect(execFileSync("git", ["status", "--porcelain"], { cwd: dir }).toString().trim()).toBe("M src/greet.js"); // test removed, fix kept
  }, 60_000);

  it("discards files outside test paths even if a backend writes them directly", async () => {
    const { dir, res } = await runWriter([{ "src/extra.js": "x" }]);
    expect(res.status).toBe("unverified");
    expect(execFileSync("git", ["status", "--porcelain"], { cwd: dir }).toString().trim()).toBe("M src/greet.js");
  }, 60_000);
});

describe("a project without a test command", () => {
  const none = Config.parse({ fix: { regressionTests: { retries: 0 } } });
  async function write(files: Record<string, string>, f: LedgerEntry = finding) {
    const dir = repo();
    const ctx = { root: dir, cfg: none, depPolicy: DepPolicy.parse({}), workDir: path.join(dir, ".git") };
    const backend = scripted([files]);
    return { dir, backend, res: await writeRegressionTest(f, { backend, ctx, stateRoot: dir, fixFiles: ["src/greet.js"], diff: "", suiteGreenOnHead: false }) };
  }

  it("has a runner for JavaScript, TypeScript and Python", () => {
    expect([builtinFor(["a.test.mjs", "b.tsx"]), builtinFor(["tests/test_a.py"]), builtinFor(["a.go"]), builtinFor(["a.js", "b.py"]), builtinFor([])]).toEqual(["node", "python", null, null, null]);
  });

  it("does not ask an agent for a test in a language it cannot run", async () => {
    const { res, backend } = await write({}, { ...finding, file: "a.go" });
    expect([res.status, backend.calls]).toEqual(["skipped", 0]);
  });

  describe.runIf(sandbox)("in the sandbox", () => {
    it("proves the fix with Node's own runner", async () => {
      const { dir, res } = await write({ "test/greet.test.js": GOOD });
      expect(res).toMatchObject({ status: "verified", command: "node --test test/greet.test.js" });
      expect(readFileSync(path.join(dir, "src", "greet.js"), "utf8")).toBe(FIXED);
    }, 60_000);

    it.runIf(python)(
      "runs a Python test with unittest",
      async () => {
        const dir = repo();
        mkdirSync(path.join(dir, "tests"));
        writeFileSync(path.join(dir, "calc.py"), "def add(a, b):\n    return a + b\n");
        const test = (want: number) => `import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 1), ${want})\n`;
        writeFileSync(path.join(dir, "tests", "test_ok.py"), test(2));
        writeFileSync(path.join(dir, "tests", "test_bad.py"), test(3));
        const [ok, bad] = await Promise.all(["ok", "bad"].map((n) => runTests(dir, none, [`tests/test_${n}.py`])));
        expect(ok!.output).toMatch(/Ran 1 test[\s\S]*OK/);
        expect(ok!.exitCode).toBe(0);
        expect(bad!.output).toContain("AssertionError: 2 != 3");
        expect(bad!.exitCode).toBe(1);
      },
      60_000,
    );

    it("gives a test no network, no home directory and no way to change the project", async () => {
      const secret = path.join(os.homedir(), `.levi-test-${process.pid}`);
      writeFileSync(secret, "x");
      try {
        const probe = `const t = require("node:test"); const fs = require("node:fs"); const net = require("node:net");
t.test("probe", async () => {
  const out = [];
  try { fs.readFileSync(${JSON.stringify(secret)}); out.push("HOME-READ"); } catch {}
  try { fs.writeFileSync(__dirname + "/../src/greet.js", "x"); out.push("PROJECT-WRITTEN"); } catch {}
  await new Promise((r) => net.connect(80, "1.1.1.1").on("connect", () => (out.push("NETWORK"), r())).on("error", r));
  throw new Error("probe:" + out.join(","));
});`;
        const dir = repo();
        mkdirSync(path.join(dir, "test"));
        writeFileSync(path.join(dir, "test", "p.test.js"), probe);
        const r = await runTests(dir, none, ["test/p.test.js"]);
        expect(r!.output).toContain("probe:");
        expect(r!.output).not.toMatch(/probe:(HOME|PROJECT|NETWORK)/);
        expect(readFileSync(path.join(dir, "src", "greet.js"), "utf8")).toBe(FIXED);
      } finally {
        rmSync(secret, { force: true });
      }
    }, 60_000);
  });
});
