import { readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Config, DepPolicy } from "../src/config/schema.js";
import { startMcpServer } from "../src/mcp/server.js";
import { listSkills, readSkill } from "../src/skills/skills.js";
import { TOB_COMMIT } from "../src/skills/trailofbits.js";
import { callTool, type Role, TOOLS, type ToolContext, toolsFor } from "../src/tools/registry.js";
import { capture, isolate, levi, programs, repo, sarif, stubFetch, tmp, write } from "./support.js";
import { registries } from "./registry-world.js";

const tariff = vi.hoisted(() => ({ calls: [] as unknown[][], reply: { text: "doc", isError: false }, on: false }));
vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("../src/knowledge/tariff.js", async (orig) => ({
  ...(await orig<object>()),
  tariffEnabled: () => tariff.on,
  tariffTool: async (...a: unknown[]) => (tariff.calls.push(a), tariff.reply),
}));
const transport = vi.hoisted(() => ({ value: undefined as unknown }));
vi.mock("@modelcontextprotocol/sdk/server/stdio.js", () => ({
  StdioServerTransport: function () {
    return transport.value;
  },
}));
isolate();

let root: string;
let ctx: ToolContext;
const call = async (name: string, input?: unknown, c = ctx) =>
  callTool(
    c,
    TOOLS.find((t) => t.name === name)!,
    input,
  );
const text = async (name: string, input?: unknown, c = ctx) => (await call(name, input, c)).text;

beforeEach(() => {
  vi.unstubAllGlobals();
  capture();
  programs.clear();
  tariff.calls.length = 0;
  tariff.on = false;
  tariff.reply = { text: "doc", isError: false };
  root = repo({ "src/a.js": "one\ntwo\nthree\n", "src/b.ts": "Two\n", ".gitignore": "secret.txt\n", "secret.txt": "two\n", "test/a.test.js": "ok" });
  ctx = { root, cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: tmp() };
});

describe("reading", () => {
  it("reads files in parts", async () => {
    expect(await text("read_file", { path: "src/a.js" })).toMatch(/1 {2}one\n +2 {2}two/);
    expect(await text("read_file", { path: "src/a.js", start_line: 2, end_line: 2 })).toMatch(/2 {2}two\n\[lines 3-4 not shown\]/);
    expect(await text("read_file", { path: "nope" })).toBe("No such file: nope");
    write(root, { "big.txt": "x".repeat(5 * 1024 * 1024 + 1) });
    expect(await text("read_file", { path: "big.txt" })).toBe("File too large: big.txt");
    expect(await call("read_file", { path: "secret.txt" })).toMatchObject({ isError: true, text: expect.stringContaining("excluded by .gitignore") });
    expect(await text("read_file", { path: ".git/config" })).toContain("inside .git");
    expect(await text("read_file", { path: "../x" })).toContain("escapes the project root");
    expect(await text("read_file")).toMatch(/^Invalid input: path: /);
  });

  it("lists files", async () => {
    expect(await text("list_files")).toBe(".gitignore\nsrc/a.js\nsrc/b.ts\ntest/a.test.js");
    expect(await text("list_files", { dir: "src", suffix: ".ts" })).toBe("src/b.ts");
    expect(await text("list_files", { dir: "src", suffix: ".py" })).toBe("(no files)");
    write(root, Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`many/${i}`, ""])));
    expect(await text("list_files", { dir: "many" })).toContain("[1 more]");
    const plain = { ...ctx, root: tmp() };
    expect(await text("list_files", {}, plain)).toBe("(no files)");
    write(plain.root, { "a/x.ts": "", "b.js": "", "node_modules/y.ts": "" });
    expect(await text("list_files", { suffix: ".ts" }, plain)).toBe("a/x.ts");
    write(plain.root, Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`a/many/${i}`, ""])));
    expect((await text("list_files", {}, plain)).split("\n")).toHaveLength(500);
  });

  it("searches code", async () => {
    expect(await text("search_code", { pattern: "two" })).toMatch(/src\/a.js:2:two/);
    expect(await text("search_code", { pattern: "two" })).not.toContain("secret");
    expect(await text("search_code", { pattern: "^two", ignore_case: true, path: "src" })).toContain("src/b.ts:1:Two");
    expect(await text("search_code", { pattern: "zzz" })).toBe("(no matches)");
    expect(await text("search_code", { pattern: "(" })).toMatch(/^search failed: /);
    write(root, { "l.txt": "hit\n".repeat(250) });
    expect(await text("search_code", { pattern: "hit" })).toContain("[50 more matches]");
    const plain = tmp();
    write(plain, { "x.txt": "two" });
    expect(await text("search_code", { pattern: "two" }, { ...ctx, root: plain })).toContain("x.txt:1:two");
  });

  it("detects the stack", async () => {
    expect(JSON.parse(await text("detect_stack"))).toHaveProperty("languages");
  });
});

describe("editing", () => {
  it("replaces exactly one occurrence, or creates", async () => {
    expect(await text("edit_file", { path: "src/a.js", old_text: "two", new_text: "$& 2" })).toBe("edited src/a.js");
    expect(readFileSync(path.join(root, "src/a.js"), "utf8")).toBe("one\n$& 2\nthree\n");
    expect(await text("edit_file", { path: "src/a.js", old_text: "e", new_text: "" })).toContain("found 3");
    expect(await text("edit_file", { path: "src/a.js", old_text: "", new_text: "" })).toContain("already exists");
    expect(await text("edit_file", { path: "new/x.js", old_text: "", new_text: "x" })).toBe("created new/x.js");
    symlinkSync("src", path.join(root, "link"));
    expect((await call("edit_file", { path: "link/a.js", old_text: "one", new_text: "x" })).isError).toBe(true);
    expect(await text("run_test_files", { files: ["src/a.js"] })).toBe("Error: not test files: src/a.js");
  });
});

describe("running", () => {
  it("runs the configured tests", async () => {
    expect(await text("run_tests")).toContain("No test command configured");
    expect(await text("run_test_files", { files: ["test/a.test.js"] })).toContain("no test command");
    const cfg = Config.parse({ fix: { testCommand: ["make", "test"], regressionTests: { fileCommand: ["one", "{files}"] } } });
    programs.set("make", (a) => ({ stdout: a.join(), stderr: "warn", exitCode: 2, timedOut: true }));
    programs.set("one", (a) => ({ stdout: a.join(), timedOut: true }));
    expect(await text("run_tests", {}, { ...ctx, cfg })).toMatch(/^exit code 2 \(timed out\)\n[\s\S]*test\nwarn/);
    expect(await text("run_test_files", { files: ["test/a.test.js"] }, { ...ctx, cfg })).toMatch(/^\$ one test\/a.test.js\nexit code 0 \(timed out\)/);
  });

  it("rescans files", async () => {
    expect(await text("rescan", { files: ["src/a.js"] })).toContain("WARNING");
    for (const s of ["opengrep", "gitleaks"]) programs.set(s, () => JSON.stringify({ runs: [] }));
    const before = await text("rescan", { files: ["src/a.js"] });
    expect(before).toContain("No findings in these files.");
    const report = (a: string[]) => {
      const i = a.findIndex((x) => /^--(sarif-output|output|report-path)/.test(x));
      const out = a[i]?.includes("=") ? a[i]!.split("=")[1]! : a[i + 1];
      const doc = sarif([{ ruleId: "js.sqli", file: "src/a.js", line: 1, text: "SQL injection here" }]);
      if (i >= 0 && out) writeFileSync(out, doc);
      return doc;
    };
    programs.set("opengrep", report);
    expect(await text("rescan", { files: ["src/a.js"] })).toMatch(/src\/a.js:1 \[\w+\] js.sqli — /);
  });
});

describe("packages", () => {
  it("collects evidence", async () => {
    registries({});
    expect(await text("package_evidence", { ecosystem: "npm", name: "left", version: "1.0.0" })).toContain("evidence:npm:left@1.0.0");
  });

  it("diffs published packages", async () => {
    const d = (ecosystem: string) => text("package_diff", { ecosystem, name: "a", from: "1", to: "2" });
    expect(await d("go")).toBe("package_diff is not implemented for go yet.");
    programs.set("npm", (a) => a.join(" "));
    expect(await d("npm")).toContain("diff --diff=a@1 --diff=a@2");
    programs.set("npm", () => ({ exitCode: 1, stderr: "404" }));
    expect(await d("npm")).toBe("npm diff failed: 404");
    stubFetch([]);
    expect(await d("pypi")).toMatch(/^package_diff failed: /);
  });
});

describe("knowledge", () => {
  it("offers Tariff only when configured", async () => {
    const names = (r: Role) =>
      toolsFor(r)
        .map((t) => t.name)
        .filter((n) => n.startsWith("tariff_"));
    expect(names("plan")).toEqual([]);
    tariff.on = true;
    expect(names("plan")).toHaveLength(6);
    expect(names("test")).toEqual([]);
    expect(await text("tariff_search", { query: "sql", limit: 2 })).toMatch(/doc/);
    await call("tariff_get", { id: "cwe:89" });
    await call("tariff_related", { id: "cwe:89" });
    await call("tariff_requirements", { topic: "jwt" });
    await call("tariff_vuln", { purl: "pkg:npm/a@1" });
    await call("tariff_policies", {});
    expect(tariff.calls).toEqual([
      ["search", { query: "sql", limit: 2 }],
      ["get", { id: "cwe:89" }],
      ["related", { id: "cwe:89" }],
      ["requirements", { topic: "jwt" }],
      ["vuln", { purl: "pkg:npm/a@1" }],
      ["policy_templates", {}],
    ]);
    expect(await text("tariff_vuln", {})).toBe("Error: give id or purl");
    tariff.reply = { text: "down", isError: true };
    expect(await call("tariff_get", { id: "xx" })).toEqual({ text: "Error: down", isError: true });
  });

  it("offers installed skills", async () => {
    vi.stubEnv("LEVI_SKILLS", "");
    vi.stubEnv("XDG_DATA_HOME", tmp());
    expect(listSkills().map((s) => s.name)).toEqual(["opengrep:opengrep"]);
    write(path.join(process.env.XDG_DATA_HOME!, "levi/skills/trailofbits", TOB_COMMIT, "plugins"), {
      "p/skills/z/SKILL.md": "---\ndescription: finds\n  bugs\n---\nbody",
      "p/skills/a/SKILL.md": "no front matter",
      "p/skills/bad/SKILL.md": "---\na: [\n---\n",
      "p/skills/empty/x": "",
      "q/readme": "",
    });
    expect(toolsFor("chat").map((t) => t.name)).toContain("read_skill");
    expect(await text("list_skills")).toMatch(/^opengrep:opengrep: .+\np:a: \np:bad: \np:z: finds bugs$/);
    expect(await text("read_skill", { name: "p:z" })).toContain("body");
    expect(await text("read_skill", { name: "nope" })).toBe("Error: no skill named nope; see list_skills");
    expect(() => readSkill("p:z", ".")).toThrow("not a readable text file");
    vi.unstubAllEnvs();
  });
});

it("serves one role's tools over MCP", async () => {
  levi(root);
  const connect = async (all?: boolean) => {
    const [client, server] = InMemoryTransport.createLinkedPair();
    transport.value = server;
    await startMcpServer({ role: "fix", root, stateRoot: root, all });
    const c = new Client({ name: "t", version: "1" });
    await c.connect(client);
    return c;
  };
  const names = async (c: Client) => (await c.listTools()).tools.map((t) => t.name);
  const c = await connect();
  expect(await names(c)).toEqual(["rescan", "run_tests", "search_structure"]);
  expect(await c.callTool({ name: "run_tests", arguments: {} })).toMatchObject({ isError: false, content: [{ type: "text", text: expect.stringContaining("No test command") }] });
  expect(await names(await connect(true))).toContain("edit_file");
});
