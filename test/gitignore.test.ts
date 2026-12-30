import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Config, DepPolicy, type Finding } from "../src/config/schema.js";
import { listRepoFiles } from "../src/detect/stack.js";
import { dropIgnored } from "../src/scanners/run.js";
import { callTool, toolsFor } from "../src/tools/registry.js";
import { ignoredPaths, materializeVisible, visibleFiles } from "../src/util/gitignore.js";

const SECRET = "sk-live-DO-NOT-SHOW-THIS";

function repo(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-gi-"));
  const w = (p: string, body: string) => {
    mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
    writeFileSync(path.join(dir, p), body);
  };
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, stdio: "ignore" });
  git("init", "-q", "-b", "main");
  w(".gitignore", ".env\nbuild/\n*.local\ntests/private/\n");
  w("src/a.js", "const k = process.env.KEY;\n");
  w("tracked.local", "tracked even though it matches *.local\n");
  git("add", "-A");
  git("add", "-f", "tracked.local");
  git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init");
  w(".env", `KEY=${SECRET}\n`);
  w("build/out.js", `// ${SECRET}\n`);
  w("notes.local", `${SECRET}\n`);
  w("src/new.js", "untracked but not ignored\n");
  w("sub/.gitignore", "cache.json\n");
  w("sub/cache.json", `{"k":"${SECRET}"}\n`);
  symlinkSync("/etc/hostname", path.join(dir, "src", "link.txt"));
  return dir;
}

const tool = (name: string) =>
  toolsFor("fix")
    .concat(toolsFor("test"))
    .find((t) => t.name === name)!;

describe(".gitignore is a boundary for agents", () => {
  const root = repo();
  const ctx = { root, cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: path.join(root, ".git") };

  it("knows what git ignores, including nested .gitignore files, but not tracked files", () => {
    const ig = ignoredPaths(root, [".env", "build/out.js", "notes.local", "sub/cache.json", "tracked.local", "src/a.js", "src/new.js"]);
    expect([...ig].sort()).toEqual([".env", "build/out.js", "notes.local", "sub/cache.json"]);
    const vis = visibleFiles(root)!;
    expect(vis).toContain("src/new.js");
    expect(vis).toContain("tracked.local");
    expect(vis).not.toContain(".env");
  });

  it("read_file refuses ignored files and .git, and reads everything else", async () => {
    for (const p of [".env", "build/out.js", "notes.local", "sub/cache.json", ".git/config", "./build/../.env"]) {
      const r = await callTool(ctx, tool("read_file"), { path: p });
      expect(r.isError, p).toBe(true);
      expect(r.text).not.toContain(SECRET);
    }
    expect((await callTool(ctx, tool("read_file"), { path: "src/new.js" })).text).toContain("untracked but not ignored");
    expect((await callTool(ctx, tool("read_file"), { path: "tracked.local" })).isError).toBe(false);
  });

  it("list_files and search_code never surface ignored files", async () => {
    const listed = (await callTool(ctx, tool("list_files"), { dir: "." })).text;
    expect(listed).toContain("src/a.js");
    expect(listed).toContain("src/new.js");
    for (const p of [".env", "build/out.js", "notes.local", "sub/cache.json"]) expect(listed).not.toContain(p);
    expect((await callTool(ctx, tool("list_files"), { dir: "build" })).isError).toBe(true);
    const found = await callTool(ctx, tool("search_code"), { pattern: "sk-live" });
    expect(found.text).toBe("(no matches)");
  });

  it("agents cannot write into ignored paths", async () => {
    expect((await callTool(ctx, tool("edit_file"), { path: "build/x.js", old_text: "", new_text: "x" })).isError).toBe(true);
    expect((await callTool(ctx, tool("write_test_file"), { path: "tests/private/a.test.js", old_text: "", new_text: "x" })).isError).toBe(true);
    expect(existsSync(path.join(root, "build", "x.js"))).toBe(false);
  });

  it("stack detection only lists visible files", () => {
    const files = listRepoFiles(root);
    expect(files).toContain("src/a.js");
    expect(files).not.toContain(".env");
    expect(files).not.toContain("build/out.js");
  });

  it("scanner findings in ignored files are dropped (unless configured otherwise)", () => {
    const f = (file: string) => ({ fingerprint: file, tool: "gitleaks", file }) as unknown as Finding;
    const all = [f(".env"), f("src/a.js"), f("sub/cache.json")];
    expect(dropIgnored(root, Config.parse({}), all).map((x) => x.file)).toEqual(["src/a.js"]);
    expect(dropIgnored(root, Config.parse({ scanners: { respectGitignore: false } }), all)).toHaveLength(3);
  });

  it("the Codex view holds only visible regular files", () => {
    const dest = mkdtempSync(path.join(os.tmpdir(), "levi-view-"));
    materializeVisible(root, dest);
    const all = (d: string, pre = ""): string[] =>
      readdirSync(path.join(d, pre), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? all(d, path.join(pre, e.name)) : [path.join(pre, e.name)]));
    const files = all(dest).sort();
    expect(files).toEqual([".gitignore", "src/a.js", "src/new.js", "sub/.gitignore", "tracked.local"].sort());
  });
});
