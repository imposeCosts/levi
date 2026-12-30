import { chmodSync, existsSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetSandboxProbe } from "../src/agents/sandbox.js";
import { decide, printDecision } from "../src/commands/deps.js";
import { depsDiff } from "../src/commands/deps-diff.js";
import { depsSbom, matches, parseQuery } from "../src/commands/deps-search.js";
import { DepPolicy, type EcosystemId } from "../src/config/schema.js";
import { lockInSandbox } from "../src/deps/build-lock.js";
import { healthLookup, licenseVerdict } from "../src/deps/health.js";
import { inventory } from "../src/deps/inventory.js";
import { listedPackages, readLock } from "../src/deps/lock-sources.js";
import { manifestKind } from "../src/deps/manifests.js";
import { parseRange, satisfies } from "../src/deps/ranges.js";
import { signSbom, verifySbom } from "../src/deps/sbom-sign.js";
import { registryLookup } from "../src/deps/sources.js";
import { npmImports } from "../src/deps/usage.js";
import { gitlabIdentity, resetNpmKeys, verifyImage, verifyPackage } from "../src/deps/verify.js";
import { createHash, generateKeyPairSync } from "node:crypto";
import { agents } from "./agents.js";
import { registries } from "./registry-world.js";
import { capture, commit, isolate, programs, ran, repo, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
  resetNpmKeys();
  resetSandboxProbe();
  agents({});
});

describe("version ranges", () => {
  const inside = (version: string, range: string, type = "npm") => satisfies(type, version, parseRange(range));
  it("orders pre-releases among themselves", () => {
    expect(inside("1.0.0-rc.1", ">=1.0.0-rc.2")).toBe(false);
    expect(inside("1.0.0-rc.10", ">=1.0.0-rc.2")).toBe(true);
    expect(inside("1.0.0-rc", ">=1.0.0-rc.1")).toBe(false);
    expect(inside("1.0.0-rc.1", ">=1.0.0-rc")).toBe(true);
    // Semver: numbers come before words, and words go by the alphabet.
    expect(inside("1.0.0-rc.1", ">=1.0.0-rc.x")).toBe(false);
    expect(inside("1.0.0-rc.x", ">=1.0.0-rc.1")).toBe(true);
    expect([inside("1.0.0-rc.a", ">=1.0.0-rc.b"), inside("1.0.0-rc.b", ">=1.0.0-rc.a")]).toEqual([false, true]);
    expect(inside("1.0.0-a.1", "=1.0.0-alpha.1", "pypi")).toBe(true);
  });
  it("reads single versions in brackets, wildcards with a caret, and nothing it cannot count", () => {
    expect([inside("1.0", "[1.0]", "maven"), inside("1.1", "[1.0]", "maven")]).toEqual([true, false]);
    expect([inside("0.2.9", "^0.2.x"), inside("0.3.0", "^0.2.x"), inside("1.9.0", "^1.x"), inside("7.0.0", "*")]).toEqual([true, false, true, true]);
    expect(inside("1.99999999999999999999", ">=1")).toBeNull();
  });
});

describe("lockfiles and manifests", () => {
  it("refuses a lockfile without its package table", () => {
    const bad: Array<[string, string]> = [
      ["bun.lock", '{"packages":{"a":["no-version"]}}'],
      ["Pipfile.lock", "{}"],
    ];
    for (const [f, text] of bad) expect(() => readLock(f, text), f).toThrow();
    for (const [f, text] of [
      ["pubspec.lock", "a: 1\n"],
      ["Podfile.lock", "DEPENDENCIES:\n"],
      ["Package.resolved", "{}"],
      ["mix.lock", `# ${"x".repeat(2100)}`],
    ] as const)
      expect(() => listedPackages(f, text), f).toThrow(/^no /);
  });
  it("skips table entries that name no package", () => {
    expect(readLock("pdm.lock", '[[package]]\nname = "own"\n\n[[package]]\nname = "a"\nversion = "1"\n').packages.map((p) => p.name)).toEqual(["a"]);
    expect(readLock("pylock.toml", '[[packages]]\nversion = "1"\n\n[[packages]]\nname = "a"\nversion = "1"\n').packages.map((p) => p.name)).toEqual(["a"]);
  });
  it("tells the project's own packages from downloaded ones", () => {
    const r = readLock(
      "package-lock.json",
      JSON.stringify({ packages: { "": {}, "packages/own": { version: "1.0.0" }, "node_modules/own": { link: true, resolved: "packages/own" }, "node_modules/a": { version: "1.0.0" } } }),
    );
    expect([r.local, r.packages.map((p) => p.name)]).toEqual([["own"], ["a"]]);
  });
  it("reads dotted keys, and leaves out what is no requirement", () => {
    expect(manifestKind("Cargo.toml")!.parse('[dependencies]\na.version = "1.2"\na.features = ["x"]\nb.workspace = true\n')).toEqual([{ name: "a", spec: "1.2" }]);
    expect(manifestKind("pyproject.toml")!.parse('[project]\ndependencies = ["-e .", "a>=1"]\n')).toEqual([{ name: "a", spec: ">=1" }]);
  });
  it("lists files outside a git repository, and follows no link", () => {
    const d = tmp();
    write(d, { "app/web/package-lock.json": '{"packages":{"node_modules/a":{"version":"1.0.0"}}}', "node_modules/x/package-lock.json": "{}" });
    symlinkSync("/etc/hostname", path.join(d, "yarn.lock"));
    expect(inventory(d).sources.map((s) => s.file)).toEqual(["app/web/package-lock.json"]);
    const r = repo({ "a.txt": "" });
    symlinkSync("/etc/hostname", path.join(r, "yarn.lock"));
    expect(inventory(r).gaps).toEqual([{ file: "yarn.lock", why: "a link, not followed" }]);
  });
  it("looks for imports in readable files of a normal size", () => {
    const d = repo({ "a.js": 'import x from "lodash/get";\n', "big.js": `import y from "big";\n${"x".repeat(1024 * 1024)}` });
    symlinkSync(tmp(), path.join(d, "dir.js"));
    commit(d);
    expect([...npmImports(d)]).toEqual([["lodash", "a.js:1"]]);
  });
});

describe("searching and comparing", () => {
  it("takes purls and ecosystems levi cannot gate", () => {
    expect(parseQuery("pkg:npm/lodash@1.0.0")).toMatchObject({ type: "npm", name: "lodash", version: "1.0.0" });
    const q = parseQuery("pub:http@1.0.0");
    expect([matches(q, { type: "pub", name: "http", version: "1.0.0" }), matches(q, { type: "npm", name: "http", version: "1.0.0" })]).toEqual([true, false]);
  });
  it("shows what an SBOM and the lockfiles do not share", async () => {
    const sbom = (...c: string[]) =>
      JSON.stringify({ bomFormat: "CycloneDX", components: c.map((p) => ({ type: "library", name: p.split("/")[1]!.split("@")[0], version: p.split("@")[1], purl: `pkg:${p}` })) });
    const root = repo({
      "old.json": sbom("npm/gone@1.0.0", "npm/also@1.0.0", "npm/b@1.0.0", "deb/libc@2"),
      "package-lock.json": '{"packages":{"node_modules/z":{"version":"1.0.0"},"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"2.0.0"}}}',
      "sub/bun.lockb": "\0",
    });
    expect(await depsSbom(root, "old.json", undefined, {})).toBe(2);
    const lines = io.err().split("\n");
    expect(lines.filter((l) => /^[+~-] /.test(l))).toEqual(["+ npm:a@1.0.0", "+ npm:z@1.0.0", "- npm:also@1.0.0", "- npm:gone@1.0.0", "~ npm:b 1.0.0 → 2.0.0"]);
    expect(io.err()).toMatch(/may be development dependencies[\s\S]*not compared: sub\/bun\.lockb/);
  });
  it("needs ssh-keygen for signatures", async () => {
    const d = tmp();
    write(d, { k: "", "s.json": '{"bomFormat":"CycloneDX","components":[]}', "s.json.sig": "", signers: "" });
    await expect(signSbom(d, "s.json", "k")).rejects.toThrow("ssh-keygen is not installed");
    await expect(verifySbom(d, "s.json", "signers")).rejects.toThrow("ssh-keygen is not installed");
  });
});

describe("levi deps diff", () => {
  const pom = (v: string) => `<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>`;
  it("gates Maven versions from the build file, once, and says what that misses", async () => {
    registries();
    const root = repo({ "pom.xml": pom("1.0"), "web/pom.xml": pom("1.0") });
    write(root, { "pom.xml": pom("1.1"), "web/pom.xml": pom("1.1") });
    await depsDiff(root, "HEAD", { agent: false, json: true });
    expect(JSON.parse(io.out()).decisions.map((d: { candidate: { name: string; version: string } }) => `${d.candidate.name}@${d.candidate.version}`)).toEqual(["g:a@1.1"]);
    expect(io.err()).toMatch(/Maven package\(s\) come from build files without a lockfile/);
  });
  it("does not hold a workspace package, and survives a lockfile that disappears", async () => {
    registries();
    const own = (dep: string) => JSON.stringify({ dependencies: { own: dep } });
    const lock = JSON.stringify({ packages: { "node_modules/own": { link: true } } });
    const root = repo({ "package.json": own("^1.0.0"), "package-lock.json": lock, "z/yarn.lock": "# yarn lockfile v1\n" });
    write(root, { "package.json": own("^2.0.0") });
    programs.set("git", (args, o) => {
      if (args[0] === "hash-object") rmSync(path.join(root, "z/yarn.lock"), { force: true });
      const r = spawnSync("git", args, { cwd: o.cwd, encoding: "utf8", input: o.input });
      return { exitCode: r.status ?? 1, stdout: r.stdout.replace(/\n$/, ""), stderr: r.stderr };
    });
    expect(await depsDiff(root, "HEAD", { agent: false })).toBe(0);
    expect(io.err()).toContain("no dependency changes");
  });
});

describe("the gate's agent", () => {
  it("is asked once per version, and notes are shown", async () => {
    registries({ scripts: ["p"] });
    const backend = agents({ codex: () => '{"verdict":"allow","reasons":["ok"]}' }).codex;
    const policy = DepPolicy.parse({});
    const agent = { backend, ctx: { root: "/", cfg: {} as never, depPolicy: policy, workDir: "/" }, stateRoot: "/", answers: new Map() };
    const c = { ecosystem: "npm" as const, name: "p", version: "1.0.1", from: "1.0.0", reason: "vulnerability" as const };
    const first = await decide(c, policy, agent);
    expect(await decide({ ...c, dir: "web" }, policy, agent)).toMatchObject({ final: "allow", candidate: { dir: "web" } });
    expect(backend.calls).toHaveLength(1);
    printDecision({ ...first, gate: { ...first.gate, notes: ["one person can publish it"] } });
    expect(io.err()).toContain("note: one person can publish it");
  });
});

describe("upkeep and licences", () => {
  const dd = { ok: false as const, error: "x" };
  const health = (ecosystem: EcosystemId, name: string, routes: Parameters<typeof stubFetch>[0]) => {
    stubFetch(routes);
    return healthLookup({ ecosystem, name, version: "1.0.0" }, { ok: true }, dd);
  };
  it("takes the newest date, and does without the owners when they cannot be read", async () => {
    const [old, now] = ["2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z"];
    expect(await health("pypi", "p", [[/pypi/, { info: { version: "2" }, urls: [now, old, "junk"].map((t) => ({ upload_time_iso_8601: t })), ownership: { roles: [1, 2] } }]])).toEqual({
      ok: true,
      latest: "2",
      latestAt: now,
      maintainers: 2,
      license: undefined,
    });
    expect(
      await health("cargo", "p", [
        [/owners/, 500],
        [/crates/, { crate: { max_version: "2" }, versions: [{ num: "1.0.0", created_at: old, license: "MIT/Apache-2.0" }] }],
      ]),
    ).toMatchObject({ ok: true, latest: "2", maintainers: undefined, license: "MIT OR Apache-2.0" });
    expect(
      await health("rubygems", "p", [
        [/owners/, 500],
        [/versions/, [{ number: "1.0.0", created_at: old, licenses: ["MIT"] }]],
      ]),
    ).toMatchObject({ ok: true, latest: "1.0.0", maintainers: undefined, license: "MIT" });
  });
  it("says when nothing is known", async () => {
    expect(await health("pypi", "p", [[/pypi/, 500]])).toEqual({ ok: false, error: "upkeep: HTTP 500" });
    const urls = stubFetch([[/./, {}]]);
    expect(await healthLookup({ ecosystem: "packagist", name: "a/b/c", version: "1" }, { ok: true }, dd)).toEqual({ ok: false, error: "upkeep: unexpected package name" });
    expect(urls).toEqual([]);
  });
  it("has no objection to an allowed licence", () => {
    const rules = { allow: ["MIT"], deny: [] };
    expect(licenseVerdict({ ok: true, license: "MIT" }, rules)).toBeNull();
    expect(licenseVerdict({ ok: true, license: "GPL-3.0-only" }, rules)).toMatchObject({ denied: true });
    expect(licenseVerdict(undefined, rules)).toEqual({ denied: false, text: "licence unknown" });
  });
  it("knows the publisher before a change only when that can be read", async () => {
    stubFetch([
      [/p\/1\.0\.0/, new Error("offline")],
      [/p\/2\.0\.0/, { version: { created_at: "2026-01-01", published_by: { login: "me" } } }],
    ]);
    expect(await registryLookup({ ecosystem: "cargo", name: "p", version: "2.0.0", from: "1.0.0" })).toMatchObject({ ok: true, publisher: "me", previousPublisher: undefined });
  });
});

describe("building a lockfile in the sandbox", () => {
  const wanted = { name: "a", version: "2" };
  const lockUv = (cwd: string) => lockInSandbox("uv", cwd, ["lock"], wanted);
  const LOCK = 'version = 1\n\n[[package]]\nname = "a"\nversion = "1"\nsource = { registry = "https://pypi.org/simple" }\n';
  const uv = async () => {
    const bin = path.join(tmp(), "uv");
    writeFileSync(bin, "");
    chmodSync(bin, 0o755);
    const exec = await import("../src/util/exec.js");
    vi.spyOn(exec, "which").mockImplementation(async (c) => (c === "uv" ? bin : `/usr/bin/${c}`));
  };
  it("needs the tool, and a repository to copy from", async () => {
    expect(await lockUv(repo())).toEqual({ applied: false, detail: "uv not installed" });
    if (process.platform !== "linux") return;
    await uv();
    programs.set("bwrap", () => "");
    expect((await lockUv(tmp())).detail).toContain("could not list the project's files");
  });
  it.skipIf(process.platform !== "linux")("copies no link, and changes nothing when the build fails or gives nothing back", async () => {
    await uv();
    const root = repo({ "uv.lock": LOCK });
    symlinkSync("/etc/hostname", path.join(root, "secret"));
    const seen: boolean[] = [];
    let reply: object = { exitCode: 2, stdout: "only on stdout" };
    programs.set("bwrap", (_a, o) => {
      if (o.cwd) seen.push(existsSync(path.join(o.cwd, "uv.lock")), existsSync(path.join(o.cwd, "secret")));
      if (o.cwd && "gone" in reply) rmSync(path.join(o.cwd, "uv.lock"));
      return o.cwd ? reply : "";
    });
    expect(await lockUv(root)).toEqual({ applied: false, detail: "uv lock failed in the sandbox: only on stdout" });
    expect(seen).toEqual([true, false]);
    reply = { gone: true };
    expect((await lockUv(root)).detail).toContain("the sandbox gave no uv.lock back");
    expect(readFileSync(path.join(root, "uv.lock"), "utf8")).toBe(LOCK);
  });
});

describe("who built it", () => {
  const npm = { ecosystem: "npm" as const, name: "x", version: "1.0.0" };
  const integrity = `sha512-${createHash("sha512").update("pkg").digest("base64")}`;
  const key = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "der", type: "spki" }).toString("base64");
  const world = (keys: unknown, attestations?: unknown[], name = "x") =>
    stubFetch([
      [/v1\/keys/, keys],
      [/v1\/attestations/, { attestations }],
      [/\.tgz/, () => new Response("pkg")],
      [
        /registry\.npmjs/,
        { name, dist: { integrity, tarball: "https://registry.npmjs.org/x/-/x-1.0.0.tgz", signatures: [{ keyid: "k", sig: "AAAA" }], ...(attestations ? { attestations: {} } : {}) } },
      ],
    ]);
  const slsa = (repository: string) => ({
    predicateType: "https://slsa.dev/provenance/v1",
    bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify({ predicate: { buildDefinition: { externalParameters: { workflow: { repository } } } } })).toString("base64") } },
  });

  it("does not call a signature by an unknown key good or bad", async () => {
    world({ keys: [{ keyid: "other", key, expires: null }] });
    expect(await verifyPackage(npm)).toMatchObject({ signature: "unknown-key" });
    resetNpmKeys();
    world(new Error("offline"));
    expect(await verifyPackage(npm)).not.toHaveProperty("signature");
  });
  it("counts an attestation only when gh names the repository", async () => {
    world({ keys: [] }, [slsa("https://github.com/o/r")]);
    programs.set("gh", () => "[]");
    expect(await verifyPackage(npm)).toMatchObject({ attestation: "unchecked", detail: "gh did not say which repository it verified" });
    world({ keys: [] }, []);
    expect(await verifyPackage(npm)).toMatchObject({ attestation: "unchecked", detail: "no SLSA v1 provenance in the answer" });
  });
  it("makes no directory for a package named like a path", async () => {
    world({ keys: [] }, [{ predicateType: "https://slsa.dev/provenance/v0.2" }]);
    programs.set("npm", () => "{}");
    expect(await verifyPackage({ ...npm, name: "@o/.." })).toMatchObject({ attestation: "unchecked", detail: "unusual package name" });
    expect(ran.some((r) => r.cmd === "npm")).toBe(false);
  });
  it("reads nothing from a certificate whose GitLab fields are damaged", () => {
    const der = Buffer.from(readFileSync(new URL("./fixtures/gitlab-certificate.txt", import.meta.url), "utf8"), "base64");
    const at = der.indexOf(Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 12])) + 12 + 2;
    const without = Buffer.from(der);
    without[at - 3] = 99; // no such extension
    expect(gitlabIdentity(without)).toBeUndefined();
    expect(der[at]).toBe(0x0c); // the text inside the extension
    // Another type, a length of three bytes, and a length beyond the end.
    for (const bytes of [[0x16], [0x0c, 0x83], [0x0c, 0x82, 0xff, 0xff]]) {
      const bad = Buffer.from(der);
      bad.set(bytes, at);
      expect(gitlabIdentity(bad)).toBeUndefined();
    }
  });
  it("needs gh for an image", async () => {
    expect(await verifyImage(`ghcr.io/o/a@sha256:${"a".repeat(64)}`, "o/a")).toEqual({ attestation: "unchecked", detail: "gh is not installed" });
  });

  describe("on PyPI", () => {
    const p = { ecosystem: "pypi" as const, name: "x", version: "1.0.0" };
    const file = Buffer.from("sdist");
    const st = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64");
    const pypi = (prov: unknown, o: { urls?: object[]; info?: object } = {}) =>
      stubFetch([
        [/integrity\/x\/1\.0\.0\/x-1\.tar\.gz\/provenance/, prov],
        [/files\.pythonhosted\.org/, () => new Response(new Uint8Array(file))],
        [
          /pypi\.org\/pypi/,
          {
            info: { project_urls: { Homepage: "https://x.example", Tracker: "https://github.com/o/r" } },
            urls: [
              { filename: "x.whl", url: "w", packagetype: "bdist_wheel" },
              { filename: "x-1.tar.gz", url: "https://files.pythonhosted.org/x-1.tar.gz", packagetype: "sdist", digests: { sha256: createHash("sha256").update(file).digest("hex") } },
            ],
            ...o,
          },
        ],
      ]);
    const bundle = (o: { kind?: string; statement?: object } = {}) => ({
      attestation_bundles: [
        {
          publisher: { kind: "GitHub", repository: "o/r", ...o },
          attestations: [
            {
              envelope: { statement: st(o.statement ?? { predicateType: "https://docs.pypi.org/attestations/publish/v1" }), signature: "s" },
              verification_material: { certificate: "c", transparency_entries: [] },
            },
          ],
        },
      ],
    });

    it("lets gh check the smallest file against the publisher", async () => {
      programs.set("gh", (_a, o) => {
        expect(readFileSync(path.join(o.cwd!, "artifact"), "utf8")).toBe("sdist");
        expect(JSON.parse(readFileSync(path.join(o.cwd!, "bundle.json"), "utf8"))).toMatchObject({
          verificationMaterial: { certificate: { rawBytes: "c" } },
          dsseEnvelope: { signatures: [{ sig: "s" }] },
        });
        return JSON.stringify([{ verificationResult: { signature: { certificate: { sourceRepositoryURI: "https://github.com/o/r" } } } }]);
      });
      pypi(bundle());
      expect(await verifyPackage(p)).toMatchObject({ ok: true, attestation: "verified", repository: "o/r", declared: "o/r" });
      expect(ran.find((r) => r.cmd === "gh")!.args).toEqual(expect.arrayContaining(["--repo", "o/r", "--digest-alg", "sha256", "--predicate-type", "https://docs.pypi.org/attestations/publish/v1"]));
    });
    it("says what it could not check", async () => {
      programs.set("gh", () => "[]");
      const got = async (...a: Parameters<typeof pypi>) => (pypi(...a), verifyPackage(p));
      expect(await got(404)).toMatchObject({ ok: true, attestation: "none", declared: "o/r" });
      expect(await got({})).toMatchObject({ attestation: "unchecked", detail: "PyPI gave no readable attestation (HTTP 200)" });
      expect(await got(bundle({ kind: "GitLab" }))).toMatchObject({ attestation: "unchecked", detail: expect.stringContaining("published from GitLab") });
      expect(await got(bundle({ statement: {} }))).toMatchObject({ attestation: "unchecked", detail: "the attestation has no type" });
      expect(await got(404, { urls: [] })).toMatchObject({ ok: false, error: "PyPI lists no files for this version (HTTP 200)" });
      expect(await got(404, { info: { project_urls: null, home_page: "https://github.com/o/home" } })).toMatchObject({ declared: "o/home" });
      expect(await got(404, { info: { project_urls: { Source: "https://gitlab.com/o/r" } } })).toMatchObject({ declared: undefined });
    });
  });
});
