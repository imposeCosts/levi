import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetSandboxProbe } from "../src/agents/sandbox.js";
import { Config } from "../src/config/schema.js";
import { bundleOf } from "../src/index/box.js";
import { indexHome } from "../src/index/store.js";
import { installPick, type Pick, TOOLS } from "../src/setup/tools.js";
import { callTool, type ToolContext, toolsFor } from "../src/tools/registry.js";
import { capture, isolate, programs, ran, repo, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
const home = isolate();
process.env.XDG_CACHE_HOME = path.join(home, ".cache");
process.env.LEVI_CODE_INDEX = "on";
const linux = process.platform === "linux";

let root: string;
const context = (cfg: object = {}) => ({ root, cfg: Config.parse(cfg), depPolicy: {}, workDir: tmp() }) as ToolContext;
const use = (name: string, input: object, cfg: object = {}) => {
  const c = context(cfg);
  const t = toolsFor("hunt", { cfg: c.cfg }).find((x) => x.name === name);
  if (!t) throw new Error(`${name} is not offered`);
  return callTool(c, t, input);
};
const offered = (cfg?: object, role: "hunt" | "malware" | "tooling" | "test" = "hunt") => toolsFor(role, { cfg: Config.parse(cfg ?? {}) }).map((t) => t.name);

/** Programs that exist on PATH; what they answer comes from `programs` (bwrap is what levi starts). */
function install(...names: string[]): void {
  const bin = path.join(tmp(), "bin");
  mkdirSync(bin);
  for (const n of names) {
    writeFileSync(path.join(bin, n), "#!/bin/sh\n");
    chmodSync(path.join(bin, n), 0o755);
  }
  process.env.PATH = `${bin}:${PATH}`;
}
const PATH = "/usr/bin:/bin";
const node = (filePath: string, startLine: number, name: string, lines?: number[]) => ({ name, kind: "function", filePath, startLine, lines });
const says = (callers: object[], affected: object[] = []) => `note\n${JSON.stringify({ definitions: [{ definition: node("src/a.js", 1, "f"), callers, affected }] })}\n`;
/** What the program in the sandbox was asked, after bwrap's own arguments. */
const boxedCalls = () => ran.filter((r) => r.cmd === "bwrap" && !r.args.includes("true"));
let answer: string;

beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  programs.clear();
  ran.length = 0;
  resetSandboxProbe();
  answer = says([node("src/b.js", 1, "g", [2])]);
  root = repo({ "src/a.js": "function f(x) { return x; }\n", "src/b.js": "function g() {\n  return f(\n    1);\n}\n", ".gitignore": "secret.js\n" });
  write(root, { "secret.js": "const KEY = 'hidden-value';\n" });
  install("codegraph", "bwrap", "joern", "joern-parse");
  programs.set("bwrap", (args) => (args.includes("callers") || args.includes("impact") ? answer : ""));
});

describe("which tools are offered", () => {
  it.runIf(linux)("CodeGraph by default, Joern only when asked for, neither without its program or a sandbox", () => {
    expect(offered()).toEqual(expect.arrayContaining(["search_structure", "callers", "impact"]));
    expect(offered()).not.toContain("trace_dataflow");
    expect(offered({ codeIndex: { joern: true } })).toContain("trace_dataflow");
    expect(offered({ codeIndex: { codegraph: false } })).not.toContain("callers");
    install("bwrap");
    expect(offered({ codeIndex: { joern: true } })).toEqual(expect.not.arrayContaining(["callers", "trace_dataflow"]));
  });

  it("never to roles that must not see the project", () => {
    for (const r of ["malware", "tooling", "test"] as const)
      for (const t of ["search_structure", "callers", "impact", "trace_dataflow"]) expect(offered({ codeIndex: { joern: true } }, r)).not.toContain(t);
  });
});

describe.runIf(linux)("CodeGraph", () => {
  it("shows the calling lines from the project itself", async () => {
    const r = await use("callers", { symbol: "f" });
    expect(r).toMatchObject({ isError: false });
    expect(r.text).toContain("in g: src/b.js:2: return f(");
    expect(r.text).toContain("is no proof");
  });

  it("runs without network, on a copy without ignored files, and leaves the project alone", async () => {
    write(root, { "codegraph.json": '{"exclude":["src/"]}', "src/a.js": "function f(only) { return only; }\n" });
    let copied: string[] = [];
    programs.set("bwrap", (args) => {
      if (args.includes("init"))
        copied = readdirSync(args[args.indexOf("init") + 1]!, { recursive: true })
          .map(String)
          .sort();
      return args.includes("callers") ? answer : "";
    });
    await use("callers", { symbol: "f" });
    expect(copied).toEqual(["src", "src/a.js", "src/b.js"]); // no secret.js, and no settings that could hide code
    expect(boxedCalls()).toHaveLength(2);
    for (const c of boxedCalls()) {
      expect(c.args).toContain("--unshare-net");
      expect(c.args).not.toContain(root);
      expect(c.opts.env).toMatchObject({ DO_NOT_TRACK: "1", CODEGRAPH_TELEMETRY: "0" });
    }
    expect(existsSync(path.join(root, ".codegraph"))).toBe(false);
    const index = readdirSync(indexHome()).map((d) => path.join(indexHome(), d));
    expect(index.some((d) => existsSync(path.join(d, "src")))).toBe(false); // no second copy stays
  });

  it("makes the index once for the same code, and again after a change", async () => {
    write(root, { "src/c.js": `// ${Math.random()}\n` });
    const inits = () => boxedCalls().filter((c) => c.args.includes("init")).length;
    await Promise.all([use("callers", { symbol: "f" }), use("impact", { symbol: "f" })]);
    expect(inits()).toBe(1);
    write(root, { "src/c.js": `// ${Math.random()} changed\n` });
    await use("callers", { symbol: "f" });
    expect(inits()).toBe(2);
  });

  it("does not show ignored files or places outside the project, whatever the program says", async () => {
    answer = says([node("secret.js", 1, "x", [1]), node("../../etc/passwd", 1, "y", [1]), node("/etc/passwd", 1, "z"), node("src/b.js", 999, "w")]);
    const r = await use("callers", { symbol: "f" });
    expect(r.text).not.toMatch(/hidden-value|root:|secret\.js/);
    expect(r.text).toContain("(none found)");
  });

  it("passes a name that looks like an option as a name, and refuses a file outside", async () => {
    await use("callers", { symbol: "--help" });
    expect(boxedCalls().at(-1)!.args.slice(-2)).toEqual(["--", "--help"]);
    expect((await use("callers", { symbol: "f", file: "../x" })).isError).toBe(true);
    expect((await use("callers", { symbol: "f", file: "secret.js" })).isError).toBe(true);
  });

  it("says that it failed, and does not try again for the same code", async () => {
    write(root, { "src/c.js": `// ${Math.random()}\n` });
    programs.set("bwrap", (args) => (args.includes("true") ? "" : { exitCode: 1, stderr: "out of memory" }));
    for (let i = 0; i < 2; i++) expect(await use("callers", { symbol: "f" })).toMatchObject({ isError: true, text: expect.stringContaining("out of memory") });
    expect(boxedCalls()).toHaveLength(1);
  });

  it("does not run when the sandbox does not work", async () => {
    programs.set("bwrap", () => ({ exitCode: 1, stderr: "no user namespaces" }));
    const r = await use("callers", { symbol: "f" });
    expect(r).toMatchObject({ isError: true, text: expect.stringContaining("only in a sandbox") });
    expect(boxedCalls()).toHaveLength(0);
  });

  it("tells an unknown name from no callers", async () => {
    answer = 'ℹ Symbol "nope" not found';
    expect((await use("callers", { symbol: "nope" })).text).toContain("No function or method of that name");
    answer = "rubbish";
    expect((await use("callers", { symbol: "f" })).isError).toBe(true);
  });

  it("binds a program's own directory, never one that holds the home directory", () => {
    const dir = tmp();
    write(dir, { "tool/bin/x": "", "plain/x": "" });
    expect(bundleOf(path.join(dir, "tool/bin/x"))).toMatch(/tool$/);
    expect(bundleOf(path.join(dir, "plain/x"))).toMatch(/plain$/);
    write(home, { ".local/bin/x": "", x: "" });
    expect(bundleOf(path.join(home, ".local/bin/x"))).toBeNull();
    expect(bundleOf(path.join(home, "x"))).toBeNull();
  });
});

describe.runIf(linux)("Joern", () => {
  const cfg = { codeIndex: { joern: true } };
  const q = { source_file: "src/b.js", source_line: 2, sink_file: "src/a.js", sink_line: 1 };
  const reply = (out: object) =>
    programs.set("bwrap", (args) => {
      const file = args.find((a) => a.startsWith("outFile="))?.slice(8);
      if (file) writeFileSync(file, JSON.stringify(out));
      return "";
    });

  it("shows the steps, and gives the question as values and not as code", async () => {
    reply({
      sources: 1,
      sinks: 1,
      flows: Array(3).fill([
        { file: "src/b.js", line: 2 },
        { file: "src/b.js", line: 2 },
        { file: "src/a.js", line: 1 },
        { file: "secret.js", line: 1 },
      ]),
    });
    const r = await use("trace_dataflow", q, cfg);
    expect(r.text).toMatch(/src\/b\.js:2: return f\(\n\s+src\/a\.js:1:/);
    expect(r.text).not.toMatch(/hidden-value|path 2/);
    const c = boxedCalls().at(-1)!;
    expect(c.args).toEqual(expect.arrayContaining(["--unshare-net", "srcFile=src/b.js", "srcLine=2"]));
    expect(
      readFileSync(
        c.args.find((a) => a.endsWith("flow.sc"))!,
        "utf8",
      ),
    ).not.toContain("src/b.js");
  });

  it("tells no flow from no answer", async () => {
    reply({ sources: 1, sinks: 1, flows: [] });
    expect((await use("trace_dataflow", q, cfg)).text).toContain("no proof");
    reply({ sources: 0, sinks: 1, flows: [] });
    expect((await use("trace_dataflow", q, cfg)).isError).toBe(true);
    programs.set("bwrap", () => "");
    expect((await use("trace_dataflow", q, cfg)).isError).toBe(true);
    expect((await use("trace_dataflow", { ...q, sink_file: ".gitignore" }, cfg)).isError).toBe(true);
  });
});

describe("search_structure", () => {
  const result = (paths: string[], errors: object[] = []) => JSON.stringify({ results: paths.map((p) => ({ path: p, start: { line: 1 } })), errors });

  it("names every file, so that ignore files hide nothing and ignored files stay closed", async () => {
    write(root, { ".semgrepignore": "src/\n" });
    symlinkSync("/etc/hostname", path.join(root, "src/link.js"));
    programs.set("opengrep", () => result(["./src/a.js", "./src/a.js"]));
    const r = await use("search_structure", { pattern: "-e f(...)", language: "javascript" });
    expect(r.text.match(/src\/a\.js:1/g)).toHaveLength(1);
    const { args } = ran.find((x) => x.cmd === "opengrep")!;
    expect(args.filter((a) => a.startsWith("./"))).toEqual(["./src/a.js", "./src/b.js"]);
    expect(args).toContain("--pattern=-e f(...)");
  });

  it("reports a pattern it cannot read, a missing program and files it could not parse", async () => {
    programs.set("opengrep", () => result([], [{ level: "error", message: "Invalid pattern" }]));
    expect(await use("search_structure", { pattern: "f(", language: "javascript" })).toMatchObject({ isError: true, text: expect.stringContaining("Invalid pattern") });
    programs.set("opengrep", () => result([], [{ level: "warn", path: "src/b.js", message: "Syntax error" }]));
    expect((await use("search_structure", { pattern: "f()", language: "javascript" })).text).toContain("1 files could not be parsed");
    programs.clear();
    expect(await use("search_structure", { pattern: "f()", language: "javascript" })).toMatchObject({ isError: true, text: expect.stringContaining("use search_code") });
  });

  it("stays in the project", async () => {
    programs.set("opengrep", () => result(["/etc/passwd", "secret.js"]));
    const r = await use("search_structure", { pattern: "f()", language: "javascript" });
    expect(r.text).not.toMatch(/root:|hidden-value/);
    expect((await use("search_structure", { pattern: "f()", language: "javascript", path: ".." })).isError).toBe(true);
  });
});

describe("levi setup codegraph", () => {
  const spec = TOOLS.find((t) => t.name === "codegraph")!;
  const install_ = (build: (dir: string) => void) => {
    const dir = tmp();
    mkdirSync(path.join(dir, "cg/bin"), { recursive: true });
    writeFileSync(path.join(dir, "cg/bin/codegraph"), "#!/bin/sh\necho 1.0.0\n", { mode: 0o755 });
    write(dir, { "cg/lib/x.js": "1\n" });
    build(dir);
    const tgz = path.join(dir, "a.tgz");
    execFileSync("tar", ["-czf", tgz, "-C", dir, "cg"]);
    const data = readFileSync(tgz);
    stubFetch([[/bundle/, new Response(data)]]);
    const asset = { name: "codegraph-linux-x64.tar.gz", browser_download_url: "https://x.example/bundle", size: data.length, digest: `sha256:${createHash("sha256").update(data).digest("hex")}` };
    return installPick(
      { tool: spec, release: { tag_name: "v1.0.0", draft: false, prerelease: false, published_at: "2026-01-01", assets: [asset] }, asset, ageDays: 30, skippedNewer: [] } satisfies Pick,
      { requireSignature: false },
    );
  };

  it("keeps all files of the bundle, and checks the attestation", async () => {
    programs.set("gh", () => "");
    const r = await install_(() => {});
    expect(r.verifiedBy).toContain("build attestation");
    expect(existsSync(path.join(path.dirname(r.path), "../lib/x.js"))).toBe(true);
  });

  it("refuses links, and an attestation that does not hold", async () => {
    await expect(install_((d) => symlinkSync("/tmp", path.join(d, "cg/out")))).rejects.toThrow("links or devices");
    programs.set("gh", () => ({ exitCode: 1, stderr: "Error: verifying with issuer failed" }));
    await expect(install_(() => {})).rejects.toThrow("does not hold");
    programs.set("gh", () => ({ exitCode: 4, stderr: "To get started with GitHub CLI, please run:  gh auth login" }));
    expect((await install_(() => {})).warnings.join()).toContain("could not be checked");
  });
});
