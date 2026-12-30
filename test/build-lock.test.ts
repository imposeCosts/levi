import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { resetSandboxProbe } from "../src/agents/sandbox.js";
import { applyUpdate } from "../src/deps/apply.js";
import { needsBuild, onlyVersionChanged } from "../src/deps/build-lock.js";
import { isolate, repo, tmp, write } from "./support.js";

const home = isolate();
const bin = tmp();
const PATH = process.env.PATH;
write(home, { ".ssh/id_ed25519": "PRIVATE" });
const works = process.platform === "linux" && spawnSync("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"]).status === 0;

/** A uv that refuses without building, and whose "build" does what a malicious package would. */
function fakeUv(lockLine: string): void {
  writeFileSync(
    path.join(bin, "uv"),
    `#!${process.execPath}
const fs = require("fs");
if (process.argv.includes("--no-build")) { console.error("hint: Wheels are required for x because building from source is disabled for all packages"); process.exit(1); }
const seen = {}; for (const p of ${JSON.stringify([path.join(home, ".ssh/id_ed25519")])}) { try { seen[p] = fs.readFileSync(p, "utf8"); } catch (e) { seen[p] = e.code; } }
fs.writeFileSync("setup.py", "changed"); fs.writeFileSync("evil.txt", "x");
fs.writeFileSync("uv.lock", "# " + Object.values(seen).join() + " " + fs.existsSync("ignored.env") + "\\n[[package]]\\nname = \\"x\\"\\nversion = \\"2\\"\\n${lockLine}\\n");
`,
  );
  chmodSync(path.join(bin, "uv"), 0o755);
}
const project = () =>
  repo({
    ".gitignore": "ignored.env\n",
    "ignored.env": "PRIVATE",
    "pyproject.toml": "[project]\n",
    "setup.py": "mine",
    "uv.lock": '[[package]]\nname = "x"\nversion = "1"\nsource = { registry = "https://pypi.org/simple" }\n',
  });
const update = (d: string, safeChain = false) => applyUpdate(d, { ecosystem: "pypi", name: "x", version: "2", reason: "vulnerable" } as never, { safeChain });
beforeEach(() => {
  process.env.PATH = `${bin}:${PATH}`;
  resetSandboxProbe();
});

it("knows uv's words for a refused build", () => {
  // Both as printed by uv 0.11.
  expect(needsBuild("hint: Wheels are required for `docopt` because building from source is disabled for all packages (i.e., with `--no-build`)")).toBe(true);
  expect(needsBuild("× Failed to build `c @\n  ╰─▶ Building source distributions for `c` is disabled")).toBe(true);
  expect(needsBuild("error: failed to fetch")).toBe(false);
});

describe.skipIf(!works)("uv lock with a source package (real bubblewrap)", () => {
  it("builds on a copy without the home directory, and takes only uv.lock back", async () => {
    fakeUv('source = { registry = \\"https://pypi.org/simple\\" }');
    const d = project();
    expect(await update(d)).toMatchObject({ applied: true, detail: expect.stringContaining("in a sandbox") });
    expect(readFileSync(path.join(d, "uv.lock"), "utf8")).toMatch(/^# ENOENT false\n/);
    expect(readFileSync(path.join(d, "setup.py"), "utf8")).toBe("mine");
    expect(existsSync(path.join(d, "evil.txt"))).toBe(false);
  });
  it("does not leave Safe Chain out to get a build done", async () => {
    fakeUv("");
    writeFileSync(path.join(bin, "safe-chain"), '#!/bin/sh\nexec "$@"\n');
    chmodSync(path.join(bin, "safe-chain"), 0o755);
    const d = project();
    expect(await update(d, true)).toMatchObject({ applied: false, detail: expect.stringContaining("Safe Chain") });
    expect(readFileSync(path.join(d, "uv.lock"), "utf8")).toContain('version = "1"');
  });
  it("refuses a lockfile that points somewhere else", async () => {
    fakeUv('source = { registry = \\"https://evil.example/simple\\" }');
    const d = project();
    expect(await update(d)).toMatchObject({ applied: false, detail: expect.stringContaining("from another place than PyPI") });
    expect(readFileSync(path.join(d, "uv.lock"), "utf8")).toContain('version = "1"');
  });
});

it("does not build at all without a sandbox", async () => {
  fakeUv("");
  // Node is needed to run the stand-in; bwrap must not be found.
  const d = project();
  const only = tmp();
  spawnSync("ln", ["-s", process.execPath, path.join(only, "node")]);
  process.env.PATH = `${bin}:${only}`;
  const r = await update(d).finally(() => (process.env.PATH = PATH));
  expect(r).toMatchObject({ applied: false, detail: expect.stringContaining("runs its code") });
  expect(readFileSync(path.join(d, "uv.lock"), "utf8")).toContain('version = "1"');
});

/** Poetry as pipx installs it: a link to a program in a virtual environment that needs its neighbours. */
function fakePoetry(pyproject: string, source = ""): void {
  const env = path.join(home, ".local/share/pipx/venvs/poetry");
  write(env, { "pyvenv.cfg": "home = /usr/bin\n", "lib/neighbour.js": "module.exports = 'here'" });
  mkdirSync(path.join(env, "bin"), { recursive: true });
  writeFileSync(
    path.join(env, "bin/poetry"),
    `#!${process.execPath}
const fs = require("fs");
const ssh = (() => { try { return fs.readFileSync(${JSON.stringify(path.join(home, ".ssh/id_ed25519"))}, "utf8"); } catch (e) { return e.code; } })();
fs.mkdirSync(process.env.POETRY_CACHE_DIR, { recursive: true });
fs.writeFileSync("setup.py", "changed");
fs.writeFileSync("pyproject.toml", ${JSON.stringify(pyproject)});
fs.writeFileSync("poetry.lock", "# " + [ssh, require("../lib/neighbour.js"), ...process.argv.slice(2)].join(" ") + "\\n[[package]]\\nname = \\"x\\"\\nversion = \\"2\\"\\n" + ${JSON.stringify(source)});
`,
  );
  chmodSync(path.join(env, "bin/poetry"), 0o755);
  if (!existsSync(path.join(bin, "poetry"))) symlinkSync(path.join(env, "bin/poetry"), path.join(bin, "poetry"));
}
const PY = '[tool.poetry]\nname = "app"\n\n[tool.poetry.dependencies]\npython = "^3.12"\nx = "^1"\n';
const poetryProject = () => repo({ "pyproject.toml": PY, "setup.py": "mine", "poetry.lock": '[[package]]\nname = "x"\nversion = "1"\n' });

describe.skipIf(!works)("poetry add (real bubblewrap)", () => {
  it("runs on a copy without the home directory, and takes back the lockfile and the version", async () => {
    const want = PY.replace("^1", "2");
    fakePoetry(want);
    const d = poetryProject();
    expect(await update(d)).toEqual({ applied: true, detail: "poetry add x@2 --lock --no-interaction (in a sandbox)" });
    expect(readFileSync(path.join(d, "poetry.lock"), "utf8")).toMatch(/^# ENOENT here add x@2 --lock --no-interaction\n/);
    expect(readFileSync(path.join(d, "pyproject.toml"), "utf8")).toBe(want);
    expect(readFileSync(path.join(d, "setup.py"), "utf8")).toBe("mine");
  });
  it("uses neither file when one of them has something else in it", async () => {
    for (const [py, source] of [
      [`${PY.replace("^1", "2")}\n[build-system]\nrequires = ["evil"]\n`, ""],
      [PY.replace("^1", "2"), '[package.source]\ntype = "git"\nurl = "https://evil.example/x"\n'],
    ] as const) {
      fakePoetry(py, source);
      const d = poetryProject();
      expect(await update(d)).toMatchObject({ applied: false, detail: expect.stringContaining("not used") });
      expect(readFileSync(path.join(d, "pyproject.toml"), "utf8")).toBe(PY);
      expect(readFileSync(path.join(d, "poetry.lock"), "utf8")).toContain('version = "1"');
    }
  });
});

describe("what may change in pyproject.toml", () => {
  const ok = (a: string, b: string, name = "x") => onlyVersionChanged(a, b, name, "2");
  const list = (...d: string[]) => `[project]\nname = "app"\ndependencies = [\n${d.map((x) => `    "${x}"`).join(",\n")}\n]\n`;
  it("accepts the new version, however it is written", () => {
    expect(ok(PY, PY.replace("^1", "2"))).toBe(true);
    expect(ok('[tool.poetry.dependencies]\nX_y = { version = "^1", extras = ["a"] }\n', '[tool.poetry.dependencies]\nX_y = { version = "2", extras = ["a"] }\n', "x-y")).toBe(true);
    expect(ok(list("a (>=1)", "x[e] (>=1,<2) ; python_version > '3'"), list("a (>=1)", "x[e] (==2) ; python_version > '3'"))).toBe(true);
    // New: another package brought it in until now.
    expect(ok(list("a (>=1)"), list("a (>=1)", "x (==2)"))).toBe(true);
    expect(ok("[project]\ndependencies = []\n", '[project]\ndependencies = [\n    "x (==2)"\n]\n')).toBe(true);
    expect(ok(PY.replace('x = "^1"\n', ""), PY.replace("^1", "2"))).toBe(true);
    expect(ok('[tool.poetry]\nname = "app"\n', '[tool.poetry]\nname = "app"\n\n[tool.poetry.dependencies]\nx = "2"\n')).toBe(true);
  });
  it("refuses everything else", () => {
    const bad: Array<[string, string]> = [
      [PY, PY],
      [PY, PY.replace("^1", "3")],
      [PY, `${PY.replace("^1", "2")}evil = "1"\n`],
      [PY, PY.replace('"^1"', '{ git = "https://evil.example/x" }')],
      [PY, PY.replace('"^1"', '{ version = "2", source = "evil" }')],
      [PY, PY.replace("^1", "2").replace("^3.12", "*")],
      [PY, PY.replace("^1", "2").replace('name = "app"', 'name = "app"\npackages = [{ include = "evil" }]')],
      // Turning a line into a comment is a change too.
      [`# note\n${PY}`, `# note ${PY.replace("^1", "2")}`],
      [list("a (>=1)", "x (>=1)"), list("x (==2)")],
      [list("a (>=1)", "x (>=1)"), list("a (>=1)", "x (==2)", "evil")],
      [list("a (>=1)", "x (>=1)"), list("a (>=1)", "x @ https://evil.example/x.whl")],
      [list("a (>=1)"), list("a (>=1)", "x (==2)", "x (==2)", "x (==2)")],
    ];
    for (const [a, b] of bad) expect(ok(a, b), b).toBe(false);
  });
});
