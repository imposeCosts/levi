import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { depsInstall } from "../src/commands/deps-install.js";
import { versionToInstall } from "../src/deps/add.js";
import { agents } from "./agents.js";
import { registries } from "./registry-world.js";
import { capture, git, isolate, programs, ran, repo, stubFetch, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

let io: ReturnType<typeof capture>;
let seq = 0;
const fresh = (s: string) => `${s}-i${++seq}`;
const o = { agent: false };
const read = (root: string, f: string) => readFileSync(path.join(root, f), "utf8");
const project = (more: Record<string, string> = {}) => repo({ "package.json": '{"dependencies":{}}', "package-lock.json": '{"packages":{}}', ".gitignore": ".levi/\nnode_modules/\n", ...more });
const installs = () => ran.filter((r) => r.cmd === "npm" && !r.args.includes("--package-lock-only"));

/** npm: "--package-lock-only" writes both files, a plain install does `install`. */
function npm(pulls: Record<string, string> = {}, install: (cwd: string) => string | { exitCode: number; stderr: string } = () => "") {
  programs.set("npm", (a, opts) => {
    const cwd = opts.cwd!;
    if (!a.includes("--package-lock-only")) return install(cwd);
    const at = a[1]!.lastIndexOf("@");
    const [name, version] = [a[1]!.slice(0, at), a[1]!.slice(at + 1)];
    const [pkg, lock] = [JSON.parse(read(cwd, "package.json")), JSON.parse(read(cwd, "package-lock.json"))];
    pkg.dependencies[name] = `^${version}`;
    for (const [n, v] of Object.entries({ [name]: version, ...pulls })) lock.packages[`node_modules/${n}`] = { version: v };
    writeFileSync(path.join(cwd, "package.json"), JSON.stringify(pkg));
    writeFileSync(path.join(cwd, "package-lock.json"), JSON.stringify(lock));
    return "";
  });
}
const untouched = (root: string) => {
  expect(git(root, "status", "--porcelain")).toBe("");
  expect(git(root, "branch", "--format=%(refname:short)")).toBe("main");
  expect(installs()).toEqual([]);
};

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
  agents({});
  registries();
});

describe("levi deps install", () => {
  it("installs a package once it and what it pulls in passed, without scripts", async () => {
    const [name, helper] = [fresh("lib"), fresh("helper")];
    const root = project();
    npm({ [helper]: "1.0.0" });
    expect(await depsInstall(root, [name], { ...o, json: true })).toBe(0);
    expect(JSON.parse(io.out())).toMatchObject({ installed: true, decisions: [{ final: "allow", candidate: { name, version: "2.0.0" } }] });
    expect(read(root, "package.json")).toContain(`"${name}":"^2.0.0"`);
    expect(read(root, "package-lock.json")).toContain(helper);
    expect(installs()).toHaveLength(1);
    expect(installs()[0]!.opts.cwd).toBe(root);
    for (const r of ran.filter((x) => x.cmd === "npm")) expect(r.args).toContain("--ignore-scripts");
    expect(git(root, "branch", "--format=%(refname:short)")).toBe("main");
    expect(git(root, "log", "--oneline").split("\n")).toHaveLength(1);
  });

  it("changes nothing when a package, or one it pulls in, does not pass", async () => {
    const [bad, evil, young, ok] = [fresh("bad"), fresh("evil"), fresh("young"), fresh("ok")];
    registries({ malicious: [bad, evil], fresh: [young] });
    const root = project();
    npm({ [evil]: "1.0.0" });
    expect(await depsInstall(root, [ok, bad], o)).toBe(3);
    expect(await depsInstall(root, [young], o)).toBe(2);
    expect(ran.some((r) => r.cmd === "npm")).toBe(false);
    expect(await depsInstall(root, [ok], o)).toBe(3);
    expect(io.err()).toContain(`${evil}@1.0.0 (block`);
    expect(io.err()).toContain("nothing was installed or changed");
    untouched(root);
  });

  it("changes nothing with --dry-run", async () => {
    const root = project();
    npm();
    expect(await depsInstall(root, [fresh("lib")], { ...o, dryRun: true })).toBe(0);
    expect(io.err()).toContain("would change package-lock.json, package.json and install");
    untouched(root);
  });

  it("keeps uncommitted changes to the manifest, and leaves other files alone", async () => {
    const root = project();
    write(root, { "package.json": '{"name":"mine","dependencies":{}}', "notes.txt": "x" });
    npm();
    expect(await depsInstall(root, [`${fresh("lib")}@1.0.1`], o)).toBe(0);
    expect(read(root, "package.json")).toMatch(/"name":"mine".*\^1\.0\.1/);
    expect(read(root, "notes.txt")).toBe("x");
    // Again, on top of the change that is not committed.
    expect(await depsInstall(root, [`${fresh("lib")}@1.0.1`], o)).toBe(0);
    expect(Object.keys(JSON.parse(read(root, "package.json")).dependencies)).toHaveLength(2);
  });

  it("puts the files back when the install fails or installs something else", async () => {
    const root = project();
    npm({}, () => ({ exitCode: 1, stderr: "ENOSPC" }));
    expect(await depsInstall(root, [fresh("lib")], o)).toBe(1);
    expect(io.err()).toContain("ENOSPC");
    expect(git(root, "status", "--porcelain")).toBe("");
    npm({}, (cwd) => (writeFileSync(path.join(cwd, "package-lock.json"), '{"packages":{"node_modules/sneaky":{"version":"1.0.0"}}}'), ""));
    expect(await depsInstall(root, [fresh("lib")], o)).toBe(1);
    expect(io.err()).toContain("sneaky@1.0.0");
    expect(git(root, "status", "--porcelain")).toBe("");
  });

  it("does not overwrite a manifest that changed meanwhile", async () => {
    const root = project();
    npm();
    const real = programs.get("npm")!;
    programs.set("npm", (a, opts) => (writeFileSync(path.join(root, "package.json"), '{"edited":1}'), real(a, opts)));
    await expect(depsInstall(root, [fresh("lib")], o)).rejects.toThrow("package.json changed while levi was checking");
    expect(read(root, "package.json")).toBe('{"edited":1}');
    expect(installs()).toEqual([]);
  });

  it("works in a directory of a larger repository", async () => {
    const root = repo({ "web/package.json": '{"dependencies":{}}', "web/package-lock.json": '{"packages":{}}', ".gitignore": ".levi/\n" });
    npm();
    const name = fresh("lib");
    expect(await depsInstall(path.join(root, "web"), [name], o)).toBe(0);
    expect(read(root, "web/package.json")).toContain(name);
    expect(existsSync(path.join(root, "package.json"))).toBe(false);
  });

  it("refuses what is not a plain package and version", async () => {
    const root = project();
    for (const [w, why] of [
      ["github:a/b", "not a package name"],
      ["--registry=x", "not a package name"],
      ["a@^1.0.0", "one exact version"],
      ["a@latest", "one exact version"],
      ["a@npm:b@1.0.0", "one exact version"],
      ["cargo:serde", "not cargo"],
      ["pypi:requests", "no uv.lock"],
    ] as const)
      await expect(depsInstall(root, [w], o), w).rejects.toThrow(why);
    await expect(depsInstall(root, ["a", "a@1.0.0"], o)).rejects.toThrow("named twice");
    await expect(depsInstall(repo({ "package.json": "{}", "yarn.lock": "" }), ["a"], o)).rejects.toThrow("not with yarn.lock");
    await expect(depsInstall(repo({ "package.json": "{}" }), ["a"], o)).rejects.toThrow("no package-lock.json or pnpm-lock.yaml");
    await expect(depsInstall(repo({ "package.json": "{}", "uv.lock": "" }), ["a"], o)).rejects.toThrow("write npm:a or pypi:a");
    const gone = fresh("gone");
    registries({ missing: [gone] });
    await expect(depsInstall(root, [gone], o)).rejects.toThrow("not on the public registry");
    untouched(root);
  });
});

describe("choosing a version", () => {
  const now = Date.parse("2026-01-31T00:00:00Z");
  it("takes the newest stable one past the cooldown", async () => {
    const time = { "1.0.0": "2025-01-01", "1.1.0": "2025-06-01", "1.2.0": "2025-07-01", "1.3.0": "2026-01-30", "2.0.0-rc.1": "2025-08-01", "2.0.0": "2025-09-01" };
    const versions = { ...Object.fromEntries(Object.keys(time).map((v) => [v, {}])), "1.2.0": { deprecated: "broken" } };
    stubFetch([[/npmjs/, { time, versions, "dist-tags": { latest: "1.3.0" } }]]);
    expect(await versionToInstall("npm", "x", 7, now)).toBe("1.1.0");
    expect(await versionToInstall("npm", "x", 0, now)).toBe("1.3.0");
    expect(await versionToInstall("npm", "x", 5000, now)).toBe("1.3.0");
  });
  it("skips yanked releases on PyPI", async () => {
    const f = (d: string, yanked = false) => [{ upload_time_iso_8601: d, yanked }];
    stubFetch([[/pypi/, { releases: { "1.0": f("2025-01-01"), "1.1": f("2025-02-01", true), "1.2": f("2026-01-30"), "1.3": [] } }]]);
    expect(await versionToInstall("pypi", "x", 7, now)).toBe("1.0");
    stubFetch([[/pypi/, 404]]);
    expect(await versionToInstall("pypi", "x", 7, now)).toBeNull();
    stubFetch([[/pypi/, 500]]);
    await expect(versionToInstall("pypi", "x", 7, now)).rejects.toThrow("HTTP 500");
  });
});
