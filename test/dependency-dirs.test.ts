import { existsSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { checkGitignore } from "../src/commands/init.js";
import { Config } from "../src/config/schema.js";
import { detectWorkspaces } from "../src/detect/workspaces.js";
import { dropIgnored, scanRepo } from "../src/scanners/run.js";
import { TOOLS } from "../src/tools/registry.js";
import { copyVisibleTree, hasIgnoreRules, isIgnored, nestedRepos, unignoredDependencyDirs, visibleFiles } from "../src/util/gitignore.js";
import { capture, finding, git, isolate, levi, programs, ran, repo, sarif, tmp, write } from "./support.js";

const answer = vi.hoisted(() => ({ yes: true, asked: [] as string[] }));
vi.mock("@inquirer/prompts", () => ({
  confirm: async (o: { message: string }) => (answer.asked.push(o.message), answer.yes),
  checkbox: vi.fn(),
  input: vi.fn(),
  select: vi.fn(),
}));
vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

let root: string;
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
  answer.yes = true;
  answer.asked.length = 0;
  root = repo({ "src/a.js": "x\n", "old/node_modules/kept.js": "committed\n", ".gitignore": ".levi/\nlocal.*" });
  write(root, { "node_modules/x/i.js": "", "apps/web/node_modules/y/i.js": "", "apps/web/b.js": "", "local.tf": "", "old/node_modules/new.js": "" });
});

describe("dependency folders missing from .gitignore", () => {
  it("are found at any depth and hidden, except for committed files", () => {
    expect(unignoredDependencyDirs(root)).toEqual(["apps/web/node_modules", "node_modules", "old/node_modules"]);
    expect(visibleFiles(root)!.sort()).toEqual([".gitignore", "apps/web/b.js", "old/node_modules/kept.js", "src/a.js"]);
    const files = ["apps/web/node_modules/y/i.js", "old/node_modules/kept.js", "local.tf", "src/a.js"].map((file) => finding({ file }));
    expect(dropIgnored(root, Config.parse({}), files).map((f) => f.file)).toEqual(["old/node_modules/kept.js", "src/a.js"]);
  });

  it("are not opened by gitleaks, trivy or the code scanner", async () => {
    const seen: Record<string, boolean[]> = {};
    for (const [tool, flag] of [
      ["gitleaks", "--report-path"],
      ["trivy", "--output"],
    ] as const) {
      programs.set(tool, (a, o) => {
        seen[tool] = ["src/a.js", "apps/web/b.js", "old/node_modules/kept.js", "node_modules", "apps/web/node_modules", "local.tf"].map((f) => existsSync(path.join(o.cwd!, f)));
        writeFileSync(a[a.indexOf(flag) + 1]!, sarif([{ ruleId: "r", file: "src/a.js" }]));
        return "";
      });
    }
    programs.set("opengrep", () => sarif([]));
    const cfg = Config.parse({ scanners: { rules: ["builtin"], exclude: [], sca: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false, kev: false } });
    const r = await scanRepo(root, cfg, levi(root).workDir);
    const want = [true, true, true, false, false, false];
    expect(seen).toEqual({ gitleaks: want, trivy: want });
    expect(new Set(r.findings.map((f) => f.file))).toEqual(new Set(["src/a.js"]));
    expect(ran.find((x) => x.cmd === "opengrep")!.args.join(" ")).toContain("--exclude node_modules");
  });

  it("are skipped outside a repository, where nested repositories keep their own rules", () => {
    const dir = tmp();
    write(dir, { "a.js": "", "p/node_modules/x.js": "", "app/.gitignore": "secret\n", "app/secret": "", "app/b.js": "" });
    git(path.join(dir, "app"), "init", "-q");
    const dest = tmp();
    copyVisibleTree(dir, dest);
    expect(["a.js", "app/b.js", "p/node_modules", "app/secret"].map((f) => existsSync(path.join(dest, f)))).toEqual([true, true, false, false]);
  });

  it("does not take ignored folders for workspaces", () => {
    write(root, { "package.json": '{"workspaces":["apps/*"]}', "apps/web/package.json": "{}", "apps/local.x/package.json": "{}" });
    expect(detectWorkspaces(root).map((w) => w.dir)).toEqual(["apps/web"]);
  });
});

describe("a folder that holds repositories", () => {
  let dir: string;
  beforeEach(() => {
    dir = tmp();
    write(dir, { "loose.js": "hello\n", "app/.gitignore": ".env\n.next/\n", "app/.env": "hello SECRET\n", "app/.next/a.js": "hello\n", "app/b.js": "hello\n" });
    git(path.join(dir, "app"), "init", "-q");
  });
  const call = async (name: string, args: object) => TOOLS.find((t) => t.name === name)!.run({ root: dir, cfg: Config.parse({}), workDir: dir } as never, args as never) as Promise<string>;

  it("follows each repository's own rules", () => {
    expect([hasIgnoreRules(dir), hasIgnoreRules(tmp())]).toEqual([true, false]);
    expect(nestedRepos(dir)).toEqual(["app"]);
    expect(visibleFiles(dir)!.sort()).toEqual(["app/.gitignore", "app/b.js", "loose.js"]);
    expect(["app/.env", "app/.next/a.js", "app/b.js", "loose.js"].map((f) => isIgnored(dir, f))).toEqual([true, true, false, false]);
  });

  it("keeps ignored files from agents", async () => {
    await expect(call("read_file", { path: "app/.env" })).rejects.toThrow("excluded by .gitignore");
    expect(await call("list_files", { dir: "." })).toBe("app/.gitignore\napp/b.js\nloose.js");
    const found = await call("search_code", { pattern: "hello", path: ".", ignore_case: false });
    expect(found).toContain("app/b.js:1:hello");
    expect(found).not.toMatch(/SECRET|\.next/);
    expect(await call("search_code", { pattern: "SECRET", path: ".", ignore_case: false })).toBe("(no matches)");
  });

  it("gives the code scanner a copy, and finds the rules it was configured with", async () => {
    write(dir, { "rules.yaml": "" });
    let seen: boolean[] = [];
    programs.set("opengrep", (a, o) => {
      seen = ["app/b.js", "app/.next/a.js", "app/.env"].map((f) => existsSync(path.join(o.cwd!, f))).concat(existsSync(a[a.indexOf("--config") + 1]!));
      return sarif([{ ruleId: "r", file: "app/b.js" }]);
    });
    const cfg = Config.parse({
      scanners: { rules: ["./rules.yaml"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false, kev: false },
    });
    const r = await scanRepo(dir, cfg, levi(dir).workDir);
    expect(seen).toEqual([true, false, false, true]);
    expect(r.findings.map((f) => f.file)).toEqual(["app/b.js"]);
  });
});

describe("the .gitignore check in init", () => {
  const ignore = () => readFileSync(path.join(root, ".gitignore"), "utf8");

  it("adds the names once, on their own lines", async () => {
    await checkGitignore(root, true);
    expect(ignore()).toBe(".levi/\nlocal.*\nnode_modules/\n");
    await checkGitignore(root, true);
    expect(answer.asked).toHaveLength(1);
  });

  it("only reports without a terminal, or when told no", async () => {
    await checkGitignore(root, false);
    expect(answer.asked).toEqual([]);
    answer.yes = false;
    await checkGitignore(root, true);
    expect(ignore()).toBe(".levi/\nlocal.*");
    expect(io.err()).toContain("apps/web/node_modules");
  });

  it("does not write through a symlink", async () => {
    const target = path.join(tmp(), "victim");
    writeFileSync(target, "mine");
    git(root, "rm", "-q", "-f", ".gitignore");
    symlinkSync(target, path.join(root, ".gitignore"));
    await checkGitignore(root, true);
    expect(readFileSync(target, "utf8")).toBe("mine");
    expect(io.err()).toContain(".gitignore not changed");
  });
});
