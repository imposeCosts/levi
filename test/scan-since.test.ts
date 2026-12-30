import { existsSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { annotations, stepSummary, toSarif } from "../src/ci/github-output.js";
import { scan } from "../src/commands/scan.js";
import { log } from "../src/util/log.js";
import { capture, commit, finding, git, isolate, levi, programs, ran, repo, sarif, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false, kev: false };
let root: string;
let io: ReturnType<typeof capture>;

/** Reports each line of app.js that holds BAD, with that line as the snippet. */
function scanner(_a: string[], o: { cwd?: string }) {
  const f = path.join(o.cwd!, "app.js");
  const lines = existsSync(f) ? readFileSync(f, "utf8").split("\n") : [];
  return sarif(lines.flatMap((l, i) => (l.includes("BAD") ? [{ ruleId: "bad", file: "app.js", line: i + 1, severity: "8.0", snippet: l }] : [])));
}
const since = (o: object = {}) => scan(root, { minSeverity: "medium", since: "main", ...o });

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  programs.set("opengrep", scanner);
  ran.length = 0;
  root = repo({ "app.js": "BAD old\n" });
  levi(root, { scanners: only });
  commit(root, "levi");
  git(root, "checkout", "-q", "-b", "work");
});
afterEach(() => {
  delete process.env.GITHUB_ACTIONS;
  delete process.env.GITHUB_STEP_SUMMARY;
});

describe("levi scan --since", () => {
  it("reports only what the branch added, and leaves no trace", async () => {
    const ledger = readdirSync(path.join(root, ".levi"));
    write(root, { "app.js": "// moved down\nBAD old\n" });
    expect(await since()).toBe(0);
    write(root, { "app.js": "BAD old\nBAD new\n" });
    expect(await since({ json: true })).toBe(2);
    expect(JSON.parse(io.out().slice(io.out().lastIndexOf("[\n  {"))).map((f: { line: number }) => f.line)).toEqual([2]);
    expect(await since({ minSeverity: "critical" })).toBe(0);
    expect(git(root, "worktree", "list").split("\n")).toHaveLength(1);
    expect(readdirSync(path.join(root, ".levi"))).toEqual(ledger);
  });

  it("does not let the branch loosen its own check", async () => {
    write(root, {
      "app.js": "BAD old\nBAD new\n",
      ".levi/config.yaml": "version: 1\nscanners:\n  sast: off\n",
      ".levi/suppressions.yaml": "suppressions:\n  - { match: 'rule:bad', reason: x, owner: me }\n",
      ".gitleaksignore": "x\n",
    });
    commit(root, "sneaky");
    expect(await since()).toBe(2);
    expect(io.err()).toMatch(/edits files that can hide findings.*\.gitleaksignore.*\.levi\/config\.yaml/);
  });

  it("does not pass when a scanner stops working on the branch", async () => {
    write(root, { "app.js": "BAD old\nBAD new\n" });
    let n = 0;
    programs.set("opengrep", (a, o) => (n++ ? "rubbish" : scanner(a, o)));
    expect(await since()).toBe(1);
    expect(io.err()).toContain("does not count as passed");
    programs.clear();
    expect(await since()).toBe(1); // no scanner at all
  });

  it("knows a secret that only moved", async () => {
    git(root, "checkout", "-q", "main");
    levi(root, { scanners: { ...only, sast: "off", secrets: true } });
    write(root, { "app.js": "KEY\n" });
    commit(root, "key");
    git(root, "checkout", "-q", "-B", "work");
    programs.set("gitleaks", (a, o) => {
      const dir = existsSync(a.at(-1)!) ? a.at(-1)! : o.cwd!;
      const text = [path.join(dir, "app.js"), path.join(o.cwd!, "app.js")].filter(existsSync).map((f) => readFileSync(f, "utf8"))[0] ?? "";
      const rows = text.split("\n").flatMap((l, i) => (l.includes("KEY") ? [{ ruleId: "aws", file: "app.js", line: i + 1 }] : []));
      writeFileSync(a[a.indexOf("--report-path") + 1]!, sarif(rows));
      return "";
    });
    write(root, { "app.js": "// one\n// two\nKEY\n" });
    expect(await since()).toBe(0);
    write(root, { "app.js": "// one\n// two\nKEY\nKEY 2\n" });
    expect(await since()).toBe(2);
  });

  it("refuses what is not a commit, and works without .levi/", async () => {
    await expect(since({ since: "--output=x" })).rejects.toThrow("is not a commit here");
    root = repo({ "app.js": "ok\n" });
    write(root, { "app.js": "BAD\n" });
    expect(await since({ since: "main" })).toBe(2);
  });
});

describe("for GitHub", () => {
  it("writes SARIF without code, and not through a link", async () => {
    const file = path.join(tmp(), "out.sarif");
    write(root, { "app.js": "BAD old\nBAD new\n" });
    await since({ sarif: file });
    const text = readFileSync(file, "utf8");
    expect(text).not.toContain("BAD new");
    expect(JSON.parse(text).runs[0].results).toHaveLength(1);
    const target = path.join(tmp(), "target");
    const link = path.join(tmp(), "link.sarif");
    writeFileSync(target, "mine");
    symlinkSync(target, link);
    await expect(since({ sarif: link })).rejects.toThrow();
    expect(readFileSync(target, "utf8")).toBe("mine");
  });

  it("takes the severity of a rule from its worst finding and leaves out what has no file", () => {
    const { sarif: s, left } = toSarif([finding({ severity: "low" }), finding({ fingerprint: "b", severity: "critical", file: "a b/ü.js" }), finding({ fingerprint: "c", file: undefined })]);
    const run = (s as { runs: Array<{ tool: { driver: { rules: Array<{ properties: object }> } }; results: Array<{ locations: Array<{ physicalLocation: { artifactLocation: object } }> }> }> })
      .runs[0]!;
    expect(left).toBe(1);
    expect(run.tool.driver.rules).toHaveLength(1);
    expect(run.tool.driver.rules[0]!.properties).toMatchObject({ "security-severity": "9.5" });
    expect(run.results[1]!.locations[0]!.physicalLocation.artifactLocation).toEqual({ uri: "a%20b/%C3%BC.js" });
  });

  it("escapes names in marks and in the summary", () => {
    const f = finding({ file: "a,b:c\n::error::x.js", title: "100%\n::warning::forged | <img> @team" });
    const [mark] = annotations([f]);
    expect(mark).toBe("::error file=a%2Cb%3Ac%0A%3A%3Aerror%3A%3Ax.js,line=1,title=levi%3A high::100%25%0A::warning::forged | <img> @team");
    expect(annotations(Array.from({ length: 30 }, () => f))).toHaveLength(10);
    expect(stepSummary("h", [f], ["n"])).toContain("`100%  ::warning::forged \\| <img> @team`".replace("  ", " "));
  });

  it("marks lines and writes the summary only on GitHub", async () => {
    const page = path.join(tmp(), "summary.md");
    write(root, { "app.js": "BAD old\nBAD new\n" });
    process.env.GITHUB_STEP_SUMMARY = page;
    await since();
    expect(existsSync(page)).toBe(false);
    process.env.GITHUB_ACTIONS = "true";
    await since();
    expect(readFileSync(page, "utf8")).toContain("## levi: 1 new finding");
    expect(io.err()).toMatch(/^::error file=app\.js,line=2,/m);
  });

  it("does not let printed text give the runner commands", () => {
    process.env.GITHUB_ACTIONS = "true";
    log.info("title\n  ::add-mask::x\n##[error]y");
    expect(io.err()).not.toMatch(/^\s*::|##\[/m);
  });
});
