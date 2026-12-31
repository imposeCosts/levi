import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setup } from "../src/commands/setup.js";
import { normalizeRuleId } from "../src/scanners/normalize.js";
import { packInstalled, RULE_PACKS, rulesHome } from "../src/scanners/rules.js";
import { bumpRuntime, guessEcosystem, resolveTarget, upgrade } from "../src/commands/upgrade.js";
import type { ProjectState } from "../src/config/state.js";
import { binDir, currentPlatform, fetchReleases, type Release, TOOLS, toolsHome } from "../src/setup/tools.js";
import { agents } from "./agents.js";
import { registries, sha, tarGz } from "./registry-world.js";
import { answers, asked, capture, git, isolate, levi, programs, ran, repo, sarif, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = 0;
  setTty(false);
  agents({});
});

describe("what to upgrade to", () => {
  const cycles = [
    { cycle: "24", eol: "2099-01-01", latest: "24.3.0" },
    { cycle: "16", eol: "2020-01-01", latest: "16.20.2" },
  ];
  const work = () => path.join(tmp(), "w");

  it("resolves runtimes, frameworks and packages", async () => {
    root = tmp();
    write(root, { "package.json": '{"dependencies":{"next":"^13.1.0","x":"~1.2.3","y":"*"}}', ".nvmrc": "16\n" });
    stubFetch([[/endoflife/, cycles]]);
    expect(await resolveTarget(root, "node", work())).toMatchObject({ kind: "runtime", product: "nodejs", to: "24", usage: { version: "16" } });
    expect(await resolveTarget(root, "nodejs@22", work())).toMatchObject({ to: "22" });
    expect(await resolveTarget(root, "nextjs", work())).toMatchObject({ kind: "package", candidate: { name: "next", version: "24.3.0", from: "13.1.0" } });
    expect(await resolveTarget(root, "nextjs@16", work())).toMatchObject({ candidate: { version: "16.20.2" } });
    await expect(resolveTarget(root, "nextjs@99", work())).rejects.toThrow("give an exact next version");
    expect(await resolveTarget(root, "x@2.0.0", work())).toMatchObject({ candidate: { ecosystem: "npm", from: "1.2.3" } });
    expect(await resolveTarget(root, "@s/y@2.0.0", work())).toMatchObject({ candidate: { name: "@s/y", from: undefined } });
    expect(await resolveTarget(root, "pkg:pypi/z@2.0.0", work())).toMatchObject({ candidate: { ecosystem: "pypi", name: "z" } });
    await expect(resolveTarget(root, "x", work())).rejects.toThrow("give the version to upgrade x to");
    await expect(resolveTarget(tmp(), "x@1.0.0", work())).rejects.toThrow("cannot tell which ecosystem x belongs to");
    write(root, { "package.json": "{" });
    expect(await resolveTarget(root, "x@2.0.0", work())).toMatchObject({ candidate: { from: undefined } });
    stubFetch([]);
    await expect(resolveTarget(root, "python", work())).rejects.toThrow("no supported python release line found");
  });

  it("guesses the ecosystem from the manifest", () => {
    for (const [f, eco] of [
      ["package.json", "npm"],
      ["Pipfile", "pypi"],
      ["go.mod", "go"],
      ["Cargo.toml", "cargo"],
      ["Gemfile", "rubygems"],
      ["composer.json", "packagist"],
      ["pom.xml", "maven"],
      ["a.csproj", "nuget"],
    ] as const) {
      const d = tmp();
      write(d, { [f]: "" });
      expect(guessEcosystem(d)).toBe(eco);
    }
  });

  it("rewrites every version declaration of a runtime", () => {
    const d = tmp();
    const wf = "      node-version: 16\n      python-version: '3.8'\n";
    write(d, {
      ".nvmrc": "v16.1\n",
      "package.json": '{"engines":{"node":">=16"}}',
      ".tool-versions": "nodejs 16\npython 3.8\n",
      Dockerfile: "FROM node:16-alpine\nFROM python:3.8\n",
      ".github/workflows/ci.yml": wf,
      ".python-version": "3.8\n",
      "runtime.txt": "python-3.8.1",
      "pyproject.toml": 'requires-python = ">=3.8"\n',
      "go.mod": "module x\ngo 1.19\n",
      ".ruby-version": "ruby-2.7\n",
      "composer.json": '{"require":{"php":"^7.4"}}',
      "global.json": '{"sdk":{"version":"6.0.100"}}',
    });
    expect(bumpRuntime(d, "nodejs", "22")).toEqual([".nvmrc", "package.json", ".tool-versions", "Dockerfile", path.join(".github", "workflows", "ci.yml")]);
    bumpRuntime(d, "python", "3.13");
    for (const [p, v] of [
      ["go", "1.24"],
      ["ruby", "3.4"],
      ["php", "8.4"],
      ["dotnet", "9.0"],
    ] as const)
      expect(bumpRuntime(d, p, v)).toHaveLength(1);
    const read = (f: string) => readFileSync(path.join(d, f), "utf8");
    expect(read("Dockerfile")).toBe("FROM node:22-alpine\nFROM python:3.13\n");
    expect(read(".github/workflows/ci.yml")).toBe("      node-version: 22\n      python-version: '3.13'\n");
    expect([read(".nvmrc"), read("package.json"), read("runtime.txt"), read("pyproject.toml")]).toEqual(["v22\n", '{"engines":{"node":">=22"}}', "python-3.13", 'requires-python = ">=3.13"\n']);
    expect([read("go.mod"), read(".ruby-version"), read("composer.json"), read("global.json")]).toEqual([
      "module x\ngo 1.24\n",
      "ruby-3.4\n",
      '{"require":{"php":">=8.4"}}',
      '{"sdk":{"version":"9.0.100"}}',
    ]);
    expect(bumpRuntime(d, "cobol", "1")).toEqual([]);
  });
});

describe("levi upgrade", () => {
  // passes on Node 16, and on 22 only once the code was adapted
  const TESTS = ["node", "-e", "const r=(f)=>require('fs').readFileSync(f,'utf8');process.exit(r('.nvmrc').startsWith('16')||r('app.js').includes('new')?0:1)"];
  const only = { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false };
  const start = (fix: object = { testCommand: TESTS }, files: Record<string, string> = {}, more: object = {}) => {
    root = repo({ ".nvmrc": "16\n", "app.js": "old\n", ...files });
    state = levi(root, { scanners: only, fix, ...more } as never);
    programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "app.js"), "utf8").includes("eval") ? [{ ruleId: "eval", file: "app.js", severity: "8.0" }] : []));
  };
  const adapted = (t: { ctx: { root: string } }, text = "new\n", needs = "none") => (
    write(t.ctx.root, { "app.js": text }),
    `<status>fixed</status><summary>uses the new API</summary><needs>${needs}</needs>`
  );
  const commits = () => {
    const b = git(root, "branch", "--list", "levi/upgrade-*", "--format=%(refname:short)");
    return b ? git(root, "log", "--format=%s", `main..${b}`).split("\n") : [];
  };
  const report = () =>
    readdirSync(state.reportsDir)
      .filter((f) => f.startsWith("upgrade-") && f.endsWith(".md"))
      .map((f) => readFileSync(path.join(state.reportsDir, f), "utf8"))
      .join("\n");

  it("needs init", async () => {
    await expect(upgrade(repo(), "nodejs@22", {})).rejects.toThrow("run `levi init` first");
  });

  it("changes the version and lets the agent adapt the code", async () => {
    start({ testCommand: TESTS, retries: 3 }, {}, { output: { draftPr: true } });
    let n = 0;
    const a = agents({
      codex: (t) => {
        if (t.role === "review") return n < 4 ? "REVIEW: REJECT\nREASON: hacky" : "REVIEW: ACCEPT\nREASON: ok";
        n++;
        if (n === 1) return adapted(t, "eval(new)\n");
        if (n === 2) return adapted(t, "still wrong\n");
        return adapted(t, "new\n", "bump the base image");
      },
    });
    expect(await upgrade(root, "nodejs@22", {})).toBe(0);
    const prompts = a.codex.calls.filter((c) => c.role === "upgrade").map((c) => c.prompt);
    expect(prompts[1]).toMatch(/Your change is flagged by the scanners: \S*eval at app.js:1/);
    expect(prompts[2]).toContain("The test suite still fails with your change.");
    expect(prompts[3]).toContain("A reviewer rejected the change: hacky");
    expect(commits()).toEqual(["fix: adapt code to Node.js 16 → 22", "build: upgrade Node.js 16 → 22"]);
    expect(io.err()).toContain("still needed: bump the base image");
    expect(io.err()).toContain("draft PR not opened: gh is not installed");
    expect(report()).toContain("Patches: ");
  });

  it("stops without an agent, a test command or a declaration", async () => {
    start();
    expect(await upgrade(root, "nodejs@22", { agent: false })).toBe(1);
    expect(io.err()).toContain("the upgrade agent was not run (--no-agent)");
    expect(commits()).toHaveLength(1);
    start({});
    expect(await upgrade(root, "nodejs@22", {})).toBe(0);
    expect(io.err()).toContain("nothing checked it");
    start();
    expect(await upgrade(root, "nodejs@16", {})).toBe(1);
    expect(io.err()).toContain("no Node.js version declaration found to change");
    expect(commits()).toEqual([]);
    start({ testCommand: ["node", "-e", "process.exit(1)"] });
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("tests failed before the upgrade too");
    start({ testCommand: ["node", "-e", ""] });
    expect(await upgrade(root, "nodejs@22", {})).toBe(0);
    expect(io.err()).toContain("tests pass with the new version");
  });

  it("says why the agent could not finish", async () => {
    start({ testCommand: TESTS, retries: 0 });
    agents({ codex: () => Promise.reject(new Error("quota")) });
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("upgrade agent failed: quota");
    start({ testCommand: TESTS, retries: 0 });
    agents({ codex: () => "<status>not_fixable</status>" });
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("could not adapt the code: no changes");
    start({ testCommand: TESTS, retries: 0 });
    agents({ codex: (t) => (write(t.ctx.root, { Makefile: "x" }), "<status>fixed</status>") });
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("You changed files an upgrade may not touch (Makefile)");
    start({ testCommand: TESTS, retries: 0 });
    agents({ codex: (t) => (t.role === "review" ? Promise.reject(new Error("down")) : adapted(t)) });
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("A reviewer rejected the change: review failed: down");
  });

  it("does not call it done when the tests cannot run afterwards", async () => {
    start({ testCommand: TESTS, retries: 0 });
    agents({ codex: (t) => adapted(t) });
    const tests = await import("../src/fix/run-tests.js");
    const real = tests.runSuite;
    vi.spyOn(tests, "runSuite").mockImplementation(async (cwd, ...a) => (readFileSync(path.join(cwd, "app.js"), "utf8").includes("new") ? { ok: null, tail: "", why: "no sandbox" } : real(cwd, ...a)));
    expect(await upgrade(root, "nodejs@22", {})).toBe(1);
    expect(io.err()).toContain("the tests could not run: no sandbox");
    expect(commits()).toEqual(["build: upgrade Node.js 16 → 22"]);
  });

  it("puts a package through the supply-chain gate first", async () => {
    const files = { "package.json": '{"dependencies":{"up-ok":"1.0.0","up-new":"1.0.0"}}' };
    registries({ fresh: ["up-new"] });
    programs.set("npm", (_a, o) => (write(o.cwd!, { "package.json": '{"dependencies":{"up-ok":"2.0.0"}}' }), ""));
    start({}, files);
    expect(await upgrade(root, "up-ok@2.0.0", { agent: false })).toBe(0);
    expect(commits()).toEqual(["build: upgrade up-ok 1.0.0 → 2.0.0"]);
    start({}, files);
    expect(await upgrade(root, "up-new@2.0.0", {})).toBe(1);
    expect(io.err()).toContain("the supply-chain gate said hold: published 0.0 days ago");
    start({}, files);
    programs.set("npm", () => ({ exitCode: 1, stderr: "no" }));
    expect(await upgrade(root, "up-ok@2.0.0", { agent: false })).toBe(1);
    expect(io.err()).toContain("failed: no");
  });
});

describe("levi setup", () => {
  const p = currentPlatform();
  const SCRIPT = "#!/bin/sh\necho 1.0\n";
  const og = `opengrep_linux_${p.arch === "x64" ? "x86" : "aarch64"}`;
  const gl = `gitleaks_1.0_linux_${p.arch}.tar.gz`;
  const asset = (name: string, body: Buffer | null) => ({ name, browser_download_url: `https://dl.example/${name}`, size: 1, digest: body && `sha256:${sha(body)}` });
  const release = (assets: Release["assets"], o: Partial<Release> = {}): Release => ({ tag_name: "v1.0", draft: false, prerelease: false, published_at: "2020-01-01T00:00:00Z", assets, ...o });
  const raw = Buffer.from(SCRIPT);
  const serve = (releases: unknown, files: Record<string, unknown> = { [og]: () => new Response(SCRIPT) }) =>
    stubFetch([[/api\.github\.com/, releases], ...Object.entries(files).map(([n, b]) => [new RegExp(`${n.replaceAll(".", "\\.")}$`), b] as [RegExp, unknown])]);
  const run = (o: object = {}) => setup(tmp(), { tools: ["opengrep"], yes: true, ...o });

  it("installs a verified release and links it", async () => {
    serve([release([asset(og, raw)]), release([asset(og, raw)], { tag_name: "v2.0", published_at: new Date().toISOString() })]);
    expect(await run()).toBe(0);
    const link = path.join(binDir(), "opengrep");
    expect(readlinkSync(link)).toBe(path.join(toolsHome(), "opengrep", "v1.0", "opengrep"));
    expect(io.err()).toContain("cooldown skipped v2.0");
    expect(io.err()).toContain("verified: sha256 (GitHub asset digest)");
    expect(io.err()).toContain("is not on your PATH");
    expect(await run({ force: true })).toBe(0); // replaces its own link
  });

  it("extracts only the binary from an archive", async () => {
    const tgz = tarGz({ "README.md": "x", "d/gitleaks": SCRIPT });
    const sums = "gitleaks_1.0_checksums.txt";
    serve([release([asset(gl, null), asset(sums, null)])], { [gl]: () => new Response(new Uint8Array(tgz)), [sums]: `${sha(tgz)}  ${gl}\n` });
    expect(await run({ tools: ["gitleaks"] })).toBe(0);
    expect(io.err()).toContain(`verified: sha256 (${sums})`);
    expect(readdirSync(path.join(toolsHome(), "gitleaks", "v1.0"))).toEqual(["d"]);
  });

  it("refuses what it cannot verify", async () => {
    const fails = async (why: string, o: object = {}) => {
      expect(await run(o)).toBe(1);
      expect(io.err()).toContain(why);
    };
    serve([release([asset(og, null)])]);
    await fails("publishes no digest or checksums file");
    serve([release([asset(og, Buffer.from("other"))])]);
    await fails("SHA-256 mismatch");
    serve([release([asset(og, null), asset("checksums.txt", null)])], { "checksums.txt": "nothing\n" });
    await fails("is not listed in checksums.txt");
    serve([release([asset(og, raw)], { tag_name: "../x" })]);
    await fails("refusing release tag");
    serve([release([asset(og, raw)])], { [og]: 404 });
    await fails("download failed (404)");
    serve([release([asset(og, raw)])], { [og]: () => new Response("x", { headers: { "content-length": String(500 * 1024 * 1024) } }) });
    await fails("download too large");
    // a server that does not say how much it sends
    const endless = async function* () {
      yield { length: 500 * 1024 * 1024 };
    };
    serve([release([asset(og, raw)])], { [og]: () => Object.defineProperty(new Response("x"), "body", { value: endless() }) });
    await fails("download exceeded");
    serve([release([asset(og, raw)])], { [og]: () => new Response(null) });
    await fails("SHA-256 mismatch");
    serve([release([asset(og, raw)])]);
    await fails("this release has no per-binary cosign signature", { requireSignatures: true });
    serve([]);
    await fails("no stable releases found");
    serve(403);
    await fails("rate limited");
    serve(500);
    await fails("GitHub API 500");
  });

  it("checks the cosign signature when it can", async () => {
    const files = { [og]: () => new Response(SCRIPT), [`${og}.sig`]: "s", [`${og}.cert`]: "c" };
    serve([release([asset(og, raw), asset(`${og}.sig`, null), asset(`${og}.cert`, null)])], files);
    expect(await run()).toBe(0);
    expect(io.err()).toContain("install cosign to also verify");
    expect(await run({ requireSignatures: true })).toBe(1);
    expect(io.err()).toContain("cosign is not installed");
    programs.set("cosign", () => "");
    expect(await run()).toBe(0);
    expect(io.err()).toContain("cosign signature");
    programs.set("cosign", () => ({ exitCode: 1, stderr: "bad cert" }));
    expect(await run()).toBe(1);
    expect(io.err()).toContain("cosign signature verification FAILED");
    expect(existsSync(path.join(toolsHome(), "opengrep", "v1.0"))).toBe(false);
  });

  it("rejects archives without a plain binary", async () => {
    const d = tmp();
    symlinkSync("/etc/passwd", path.join(d, "gitleaks"));
    const { execFileSync } = await import("node:child_process");
    const linked = execFileSync("tar", ["-czf", "-", "-C", d, "gitleaks"]);
    for (const [tgz, why] of [
      [tarGz({ other: "x" }), "gitleaks not found in"],
      [linked, "is not a regular file"],
    ] as const) {
      serve([release([asset(gl, tgz)])], { [gl]: () => new Response(new Uint8Array(tgz)) });
      expect(await run({ tools: ["gitleaks"] })).toBe(1);
      expect(io.err()).toContain(why);
    }
    const good = tarGz({ gitleaks: SCRIPT });
    serve([release([asset(gl, good)])], { [gl]: () => new Response(new Uint8Array(good)) });
    programs.set("tar", (a) => (a[0] === "-tzf" ? "gitleaks\n" : { exitCode: 2, stderr: "disk full" }));
    expect(await run({ tools: ["gitleaks"] })).toBe(1);
    expect(io.err()).toContain("extracting");
  });

  it("leaves other people's files alone and notes a binary that does not run", async () => {
    const link = path.join(binDir(), "osv-scanner");
    mkdirSync(binDir(), { recursive: true });
    writeFileSync(link, "mine");
    chmodSync(link, 0o755);
    const name = `osv-scanner_linux_${p.arch === "x64" ? "amd64" : "arm64"}`;
    const bad = Buffer.from("#!/bin/sh\nexit 3\n");
    serve([release([asset(name, bad)])], { [name]: () => new Response(new Uint8Array(bad)) });
    expect(await run({ tools: ["osv-scanner"] })).toBe(0);
    expect(io.err()).toContain("was not installed by levi; left it alone");
    expect(io.err()).toContain("--version did not run cleanly");
    expect(readFileSync(link, "utf8")).toBe("mine");
    expect(await run({ tools: ["osv-scanner"] })).toBe(0); // and installs over its own copy
  });

  it("asks first, and plans with --dry-run", async () => {
    serve([release([asset(og, raw)])]);
    expect(await run({ dryRun: true })).toBe(0);
    await expect(run({ yes: false })).rejects.toThrow("not a terminal: pass --yes");
    setTty(true);
    answers.push(false);
    expect(await run({ yes: false })).toBe(1);
    await expect(run({ tools: ["nmap"] })).rejects.toThrow("unknown tool(s): nmap");
    for (const t of TOOLS) programs.set(t.bin, () => "");
    write(toolsHome(), { "yara-rules/v1.0/yara-rules-core.yar": "rule x {}" });
    serve([release([asset("yara-forge-rules-core.zip", raw)])]);
    answers.push([]);
    const plain = levi(repo()).root;
    expect(await setup(plain, {})).toBe(0);
    expect(io.err()).toContain("everything is already installed");
    expect(io.err()).not.toMatch(/(opengrep|semgrep|trailofbits)-rules/); // only when named
    answers.push(false);
    expect(await setup(plain, { tools: ["opengrep-rules"] })).toBe(1);
    expect(asked.at(-1)).toBe("Install opengrep-rules?");
    expect(io.err()).toContain("Commons Clause");
    write(path.join(rulesHome(), "opengrep-rules", RULE_PACKS[0]!.commit), { "levi-rules.json": "{}" });
    expect(await setup(plain, { tools: ["opengrep-rules"] })).toBe(0);
  });

  it("downloads Semgrep's rules only on request, after showing the licence", async () => {
    const pack = RULE_PACKS.find((p) => p.name === "semgrep-rules")!;
    expect(await setup(tmp(), { semgrepRules: true, dryRun: true })).toBe(0);
    expect(io.err()).toContain("own internal business purposes");
    await expect(setup(tmp(), { semgrepRules: true })).rejects.toThrow("not a terminal");
    programs.set("git", () => ({ exitCode: 128, stderr: "no network" }));
    expect(await setup(tmp(), { semgrepRules: true, yes: true })).toBe(1);
    expect(io.err()).toContain("semgrep-rules: git init failed: no network");
    expect(packInstalled(pack)).toBe(false);
    write(path.join(rulesHome(), "semgrep-rules"), { "older/x": "" });
    const checkout = (files: Record<string, string>) => programs.set("git", (a, o) => (a.includes("checkout") && write(o.cwd!, files), ""));
    checkout({ "python/lang/security/x.yaml": "rules: []" });
    expect(await setup(tmp(), { semgrepRules: true, yes: true })).toBe(1);
    expect(io.err()).toContain("no security rules in it");
    expect(packInstalled(pack)).toBe(false);
    const rule = (id: string) => `rules:\n  - id: ${id}\n    pattern: f(...)\n`;
    checkout({
      "python/lang/security/audit/a.yaml": rule("a"),
      "python/lang/security/a.test.yaml": rule("example"),
      "python/lang/security/k8s.yaml": "kind: Pod\n",
      "python/lang/security/broken.yaml": "rules: [\n",
      "python/lang/correctness/c.yaml": rule("c"),
      "scripts/security/s.yaml": rule("s"),
      "go/security/g.yml": rule("g"),
    });
    expect(await setup(tmp(), { tools: ["semgrep-rules"], yes: true })).toBe(0);
    expect(packInstalled(pack)).toBe(true);
    expect(readdirSync(path.join(rulesHome(), "semgrep-rules"))).toEqual([pack.commit]);
    const merged = JSON.parse(readFileSync(path.join(rulesHome(), "semgrep-rules", pack.commit, "levi-rules.json"), "utf8")) as { rules: object[] };
    expect(merged.rules).toEqual([
      { id: "go.security.g", pattern: "f(...)" },
      { id: "python.lang.security.audit.a", pattern: "f(...)" },
    ]);
    expect(io.err()).toContain("left out python/lang/security/broken.yaml");
    expect(await setup(tmp(), { semgrepRules: true })).toBe(0); // there already: no question
  });

  it("takes from the rules of Trail of Bits those that are about security", async () => {
    const pack = RULE_PACKS.find((p) => p.name === "trailofbits-rules")!;
    const rule = (id: string, category: string) => `rules:\n  - id: ${id}\n    pattern: f(...)\n    metadata: {category: ${category}}\n`;
    const files = {
      "go/nil.yaml": rule("nil", "security"),
      "go/slow.yaml": rule("slow", "performance"),
      "yaml/ansible/key.yaml": rule("key", "security"),
      "yaml/ansible/key.test.yaml": "- hosts: all\n",
      "generic/curl.yaml": rule("curl", "security") + "    languages: [generic]\n",
      ".github/x.yaml": rule("x", "security"),
      "go/none.yaml": "rules:\n  - id: none\n    pattern: f(...)\n",
    };
    programs.set("git", (a, o) => (a.includes("checkout") && write(o.cwd!, files), ""));
    expect(await setup(tmp(), { tools: ["trailofbits-rules"], yes: true })).toBe(0);
    expect(io.err()).toContain("AGPL 3.0");
    const merged = JSON.parse(readFileSync(path.join(rulesHome(), pack.name, pack.commit, "levi-rules.json"), "utf8")) as { rules: Array<{ id: string; paths?: object }> };
    expect(merged.rules.map((r) => r.id)).toEqual(["trailofbits.generic.curl", "trailofbits.go.nil", "trailofbits.yaml.ansible.key"]);
    expect(merged.rules.map((r) => !!r.paths)).toEqual([true, false, false]); // not in documentation
    expect(normalizeRuleId(`home.me.levi.rules.${pack.name}.${pack.commit}.trailofbits.go.nil`)).toBe("trailofbits.go.nil");
  });

  describe("the list to tick", () => {
    type List = { choices: { value: string; checked: boolean }[] };
    let list: Record<string, boolean>;
    /** Answers the list with `pick`, and keeps what it offered. */
    const tick = (pick: string[]) => (o: List) => ((list = Object.fromEntries(o.choices.map((c) => [c.value, c.checked]))), pick);
    const usual = TOOLS.filter((t) => !t.optional && (!t.only || t.only === p.os)).map((t) => t.name);

    beforeEach(() => {
      list = {};
      asked.length = 0;
      setTty(true);
      rmSync(path.join(toolsHome(), "yara-rules"), { recursive: true, force: true }); // left by an earlier test
      serve([release([asset(og, raw)])]);
    });

    it("starts with the usual tools on and the optional ones off", async () => {
      answers.push(tick(["opengrep"]), true);
      expect(await setup(tmp(), {})).toBe(0);
      expect(Object.keys(list).filter((n) => list[n])).toEqual(usual);
      expect(list).toMatchObject({ guarddog: false, "trailofbits-skills": false, ...(p.os === "linux" ? { joern: false } : {}) });
      expect(io.err()).toContain("checking opengrep for");
      expect(existsSync(path.join(toolsHome(), "opengrep", "v1.0"))).toBe(true);
    });

    it("installs nothing when nothing is ticked", async () => {
      answers.push(tick([]));
      expect(await setup(tmp(), {})).toBe(0);
      expect(io.err()).toContain("nothing to install");
      expect(asked).toHaveLength(1);
    });

    it("leaves out what is installed, unless with --force", async () => {
      programs.set("gitleaks", () => "");
      answers.push(tick([]), tick([]));
      await setup(tmp(), {});
      expect(list).not.toHaveProperty("gitleaks");
      expect(io.err()).toContain("already installed: gitleaks");
      await setup(tmp(), { force: true });
      expect(list).toHaveProperty("gitleaks", true);
    });

    it("installs the skills when they are ticked, after the one question", async () => {
      programs.set("git", (a, o) => (a.includes("checkout") && write(o.cwd!, { "plugins/p/skills/s/SKILL.md": "---\ndescription: d\n---\n" }), ""));
      answers.push(tick(["trailofbits-skills"]), false, tick(["trailofbits-skills"]), true);
      expect(await setup(tmp(), {})).toBe(1);
      expect(io.err()).not.toContain("skills installed");
      expect(await setup(tmp(), {})).toBe(0);
      expect(io.err()).toContain("1 skills installed");
      programs.set("git", () => ({ exitCode: 128, stderr: "no network" }));
      answers.push(tick(["trailofbits-skills"]), true);
      expect(await setup(tmp(), { force: true })).toBe(1);
      expect(io.err()).toContain("trailofbits-skills: git init failed: no network");
    });

    it("does not ask with --yes, --dry-run, named tools or no terminal", async () => {
      await setup(tmp(), { yes: true });
      await setup(tmp(), { dryRun: true });
      await setup(tmp(), { tools: ["opengrep"], dryRun: true });
      setTty(false);
      await setup(tmp(), { force: true }).catch(() => {});
      expect(asked).toEqual([]);
    });
  });

  it("uses gh when it is logged in", async () => {
    programs.set("gh", () => "[]");
    expect(await fetchReleases("a/b")).toEqual([]);
    programs.set("gh", () => ({ exitCode: 1 }));
    serve([release([])]);
    expect(await fetchReleases("a/b")).toHaveLength(1);
  });

  it("supports only known platforms", () => {
    const os = vi.spyOn(process, "platform", "get").mockReturnValue("win32");
    expect(() => currentPlatform()).toThrow("not win32");
    os.mockRestore();
    vi.spyOn(process, "arch", "get").mockReturnValue("ia32");
    expect(() => currentPlatform()).toThrow("not ia32");
  });

  it("installs the optional skills on request", async () => {
    expect(await setup(tmp(), { trailofbitsSkills: true, dryRun: true })).toBe(0);
    await expect(setup(tmp(), { trailofbitsSkills: true })).rejects.toThrow("not a terminal");
    setTty(true);
    answers.push(false);
    expect(await setup(tmp(), { trailofbitsSkills: true })).toBe(1);
    programs.set("git", () => ({ exitCode: 128, stderr: "no network" }));
    answers.push(true);
    await expect(setup(tmp(), { trailofbitsSkills: true })).rejects.toThrow("failed: no network");
    programs.set("git", (a, o) => (a.includes("checkout") && write(o.cwd!, { "plugins/p/skills/s/SKILL.md": "---\ndescription: d\n---\n" }), ""));
    answers.push(true);
    expect(await setup(tmp(), { trailofbitsSkills: true })).toBe(0);
    expect(io.err()).toContain("1 skills installed");
  });
});
