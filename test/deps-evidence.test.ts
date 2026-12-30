import { readFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DepPolicy } from "../src/config/schema.js";
import { readTarGz, readZip } from "../src/deps/archive.js";
import { contentsCheck, contentsDiff, packageContents, riskyChanges } from "../src/deps/contents.js";
import { fromPurl } from "../src/deps/ecosystems.js";
import { collectDeepEvidence, collectEvidence, type Evidence } from "../src/deps/evidence.js";
import { evaluate } from "../src/deps/gate.js";
import { guardDogCheck, guardDogScan, guardDogSignal, parseGuardDog } from "../src/deps/guarddog.js";
import { lockDiff, LOCKFILES, readLockfiles } from "../src/deps/lockfile.js";
import { compareLocks, lockedPackages, lockKind } from "../src/deps/lock-sources.js";
import { directDependencies, registryOutdated, registryVersions } from "../src/deps/outdated.js";
import { depsDevLookup, ghsaMalware, osvLookup, registryLookup, socketLookup } from "../src/deps/sources.js";
import { sha, tarGz, zip } from "./registry-world.js";
import { capture, isolate, programs, ran, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
const npm = { ecosystem: "npm" as const, name: "@scope/x", version: "1.0.0" };

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  capture();
  programs.clear();
  ran.length = 0;
  delete process.env.SOCKET_API_KEY;
});

describe("evidence sources", () => {
  it("OSV", async () => {
    stubFetch([[/osv/, { vulns: [{ id: "GHSA-1" }, { id: "MAL-1" }] }]]);
    expect(await osvLookup(npm)).toEqual({ ok: true, ids: ["GHSA-1", "MAL-1"], malicious: ["MAL-1"] });
    stubFetch([[/osv/, "not json"]]);
    expect(await osvLookup(npm)).toMatchObject({ ok: true, ids: [] });
    stubFetch([[/osv/, 500]]);
    expect(await osvLookup(npm)).toMatchObject({ error: "OSV HTTP 500" });
    stubFetch([]);
    expect(await osvLookup(npm)).toMatchObject({ error: expect.stringContaining("OSV: offline") });
  });

  it("GitHub malware advisories", async () => {
    expect(await ghsaMalware(npm)).toMatchObject({ skipped: true, error: "gh not installed" });
    programs.set("gh", () => JSON.stringify([{ ghsa_id: "GHSA-m", summary: "steals" }]));
    expect(await ghsaMalware(npm)).toEqual({ ok: true, malware: [{ id: "GHSA-m", summary: "steals" }] });
    programs.set("gh", () => "nope");
    expect(await ghsaMalware(npm)).toMatchObject({ error: expect.stringContaining("gh api JSON") });
    programs.set("gh", () => ({ exitCode: 4, stderr: "run gh auth login" }));
    expect(await ghsaMalware(npm)).toMatchObject({ skipped: true });
  });

  it("Socket", async () => {
    expect(await socketLookup(npm)).toMatchObject({ skipped: true, error: "SOCKET_API_KEY not set" });
    process.env.SOCKET_API_KEY = "test";
    const alert = { key: "k", type: "malware", severity: "critical", category: "supplyChainRisk", action: "error" };
    stubFetch([[/socket/, `noise\n[${JSON.stringify({ name: "x", alerts: [alert], score: { overall: 1 } })}]\n`]]);
    expect(await socketLookup(npm)).toEqual({ ok: true, alerts: [alert], score: { overall: 1 } });
    stubFetch([[/socket/, JSON.stringify({ name: "x" })]]);
    expect(await socketLookup(npm)).toMatchObject({ ok: true, alerts: [] });
    stubFetch([[/socket/, JSON.stringify({ _type: "purlError", value: "bad" })]]);
    expect(await socketLookup(npm)).toMatchObject({ error: 'Socket purlError: "bad"' });
    stubFetch([[/socket/, "{}"]]);
    expect(await socketLookup(npm)).toMatchObject({ error: "Socket returned no artifact" });
    stubFetch([[/socket/, 429]]);
    expect(await socketLookup(npm)).toMatchObject({ error: "Socket HTTP 429: status 429" });
    stubFetch([]);
    expect(await socketLookup(npm)).toMatchObject({ error: expect.stringContaining("Socket: offline") });
  });

  it("deps.dev", async () => {
    const urls = stubFetch([
      [/projects/, { scorecard: { overallScore: 6.1 } }],
      [/deps\.dev/, { publishedAt: "2020", isDeprecated: true, attestations: [1], relatedProjects: [{ relationType: "SOURCE_REPO", projectKey: { id: "github.com/a/b" } }] }],
    ]);
    expect(await depsDevLookup({ ecosystem: "go", name: "m", version: "1.0.0" })).toEqual({
      ok: true,
      publishedAt: "2020",
      deprecated: true,
      provenance: true,
      sourceRepo: "github.com/a/b",
      scorecard: 6.1,
    });
    expect(urls[0]).toContain("/versions/v1.0.0");
    expect(await depsDevLookup({ ecosystem: "packagist", name: "a/b", version: "1" })).toMatchObject({ skipped: true });
    stubFetch([[/deps/, 404]]);
    expect(await depsDevLookup(npm)).toMatchObject({ error: "deps.dev: version not found" });
    stubFetch([[/deps/, 500]]);
    expect(await depsDevLookup(npm)).toMatchObject({ error: "deps.dev HTTP 500" });
    stubFetch([]);
    expect(await depsDevLookup(npm)).toMatchObject({ error: expect.stringContaining("deps.dev: offline") });
  });

  it("the npm registry, with changes since the version in use", async () => {
    const v = (user: string, scripts: object, m: string[]) => ({ _npmUser: { name: user }, scripts, maintainers: m.map((name) => ({ name })) });
    const urls = stubFetch([[/npmjs/, { time: { "1.0.0": "2020" }, versions: { "0.9.0": v("ann", {}, ["ann"]), "1.0.0": v("bob", { postinstall: "x" }, ["ann", "bob"]) } }]]);
    expect(await registryLookup({ ...npm, from: "0.9.0" })).toEqual({
      ok: true,
      publishedAt: "2020",
      installScripts: ["postinstall"],
      previousInstallScripts: [],
      publisher: "bob",
      previousPublisher: "ann",
      maintainersAdded: ["bob"],
      health: {},
    });
    expect(urls[0]).toBe("https://registry.npmjs.org/@scope%2Fx");
    expect(await registryLookup({ ...npm, version: "3.0.0" })).toMatchObject({ error: "npm: version 3.0.0 not found (unpublished?)" });
  });

  it("the other registries", async () => {
    stubFetch([
      [/pypi/, { urls: [{ upload_time_iso_8601: "2021" }, { upload_time_iso_8601: "2020" }, {}] }],
      [/golang/, { Time: "2020" }],
      [/crates/, { version: { created_at: "2020", published_by: { login: "ann" } } }],
      [/rubygems/, { created_at: "2020" }],
      [/packagist/, { packages: { "a/b": [{ version: "v1.0.0", time: "2020" }] } }],
    ]);
    const at = (ecosystem: string, name = "x") => registryLookup({ ecosystem: ecosystem as "npm", name, version: "1.0.0" });
    for (const [e, n] of [["pypi"], ["go", "github.com/A/b"], ["cargo"], ["rubygems"], ["packagist", "a/b"]] as const) expect(await at(e, n), e).toMatchObject({ ok: true, publishedAt: "2020" });
    expect(await at("maven")).toMatchObject({ skipped: true });
    stubFetch([[/./, 404]]);
    for (const e of ["npm", "pypi", "cargo"]) expect(await at(e)).toMatchObject({ error: "not on the public registry" });
    stubFetch([[/./, 503]]);
    for (const e of ["npm", "pypi", "go", "cargo", "rubygems", "packagist"]) expect(await at(e)).toMatchObject({ error: expect.stringContaining("HTTP 503") });
    stubFetch([]);
    expect(await at("npm")).toMatchObject({ error: expect.stringContaining("registry: offline") });
  });

  it("collects all of it once per version", async () => {
    const urls = stubFetch([]);
    const p = { ...npm, name: "once", from: "0.9.0" };
    const ev = await collectEvidence(p);
    expect(ev.osv.ok).toBe(false);
    expect(ev.previous?.ok).toBe(false);
    const n = urls.length;
    expect(await collectEvidence(p)).toBe(ev);
    expect(urls).toHaveLength(n);
  });

  it("rejects purls it cannot use", () => {
    expect(() => fromPurl("pkg:npm/x")).toThrow("not a versioned purl");
    expect(() => fromPurl("pkg:hex/x@1")).toThrow("unsupported purl type: hex");
  });
});

describe("package contents", () => {
  const crate = (files: Record<string, string>, v: string, name: string) => tarGz(Object.fromEntries(Object.entries(files).map(([f, t]) => [`${name}-${v}/${f}`, t])));
  const reply = (b: Buffer) => () => new Response(new Uint8Array(b));

  it("compares two crate versions", async () => {
    const a = crate({ "build.rs": "// 1.0.0", "src/lib.rs": "a" }, "1.0.0", "krate");
    const b = crate({ "build.rs": "// 1.1.0\nsteal();", "src/lib.rs": "b" }, "1.1.0", "krate");
    stubFetch([
      [/static.*1\.0\.0/, reply(a)],
      [/static.*1\.1\.0/, reply(b)],
      [/api.*1\.0\.0/, { version: { checksum: sha(a) } }],
      [/api.*1\.1\.0/, { version: { checksum: sha(b) } }],
    ]);
    const p = { ecosystem: "cargo" as const, name: "krate", version: "1.1.0" };
    expect(await contentsCheck({ ...p, from: "1.0.0" })).toEqual({ ok: true, changes: ["changes build.rs: build.rs (runs at compile time)"] });
    const diff = await contentsDiff(await packageContents(p), await packageContents({ ...p, version: "1.0.0" }), tmp());
    expect(diff).toMatch(/^2 file\(s\) differ:\nM build.rs\nM src\/lib.rs/);
    expect(diff).toContain("+steal();");
  });

  it("reads PyPI source archives and wheels", async () => {
    const sdist = tarGz({ "p-1/setup.py": "x", "p-1/evil.pth": "import os" });
    const wheel = zip({ "p/__init__.py": "", "p-1.dist-info/METADATA": "m", "p/": "" });
    const file = (packagetype: string, filename: string, b: Buffer) => ({ packagetype, filename, url: `https://files.pythonhosted.org/${filename}`, digests: { sha256: sha(b) } });
    stubFetch([
      [/hosted.*gz/, reply(sdist)],
      [/hosted.*whl/, reply(wheel)],
      [/pypi\.org/, { urls: [file("sdist", "p-1.tar.gz", sdist), file("bdist_wheel", "p-1-cp39-manylinux1_x86_64.whl", wheel)] }],
    ]);
    const p = { ecosystem: "pypi" as const, name: "pyp", version: "1" };
    expect([...(await packageContents(p)).keys()]).toEqual(["sdist/setup.py", "sdist/evil.pth", "wheel/p/__init__.py", "wheel/dist-info/METADATA"]);
    expect(await collectDeepEvidence(p, DepPolicy.parse({ guarddog: true }))).toEqual({
      contents: { ok: true, changes: ["contains sdist/evil.pth: .pth file (Python runs its import lines at every start)"] },
      guarddog: { ok: false, error: "guarddog is not installed (levi setup guarddog)" },
      verification: { ok: true, attestation: "unchecked", detail: "PyPI gave no readable attestation (HTTP 200)" },
    });
  });

  it("refuses downloads it cannot verify", async () => {
    const b = tarGz({ "x/a": "" });
    const file = (o: object) => ({ urls: [{ packagetype: "bdist_wheel", filename: "x.whl", url: "https://files.pythonhosted.org/x.whl", digests: { sha256: sha(b) }, ...o }] });
    let n = 0;
    const err = async (meta: unknown, archive: unknown = reply(b)) => {
      stubFetch([
        [/pypi\.org/, meta],
        [/./, archive],
      ]);
      const r = await contentsCheck({ ecosystem: "pypi", name: `r${n++}`, version: "1" });
      return r.ok ? "" : r.error;
    };
    expect(await err(file({ url: "https://evil.example/x" }))).toBe("unexpected download host evil.example");
    expect(await err(file({ digests: {} }))).toBe("the registry gave no sha256");
    expect(await err(file({ digests: { sha256: "0".repeat(64) } }))).toBe("archive does not match the registry's sha256");
    expect(await err(file({}), 500)).toBe("download failed: HTTP 500");
    expect(await err({ urls: [] })).toBe("no source archive or wheel to read");
    expect(await err(file({}), () => new Response(new Uint8Array(41 * 1024 * 1024)))).toBe("archive is larger than 40 MB");
    await expect(packageContents({ ecosystem: "cargo", name: "a/b", version: "1" })).rejects.toThrow("unexpected crate name");
    await expect(packageContents({ ecosystem: "go", name: "a", version: "1" })).rejects.toThrow("not available for go");
  });

  it("spots files that start running by themselves", () => {
    const m = (o: Record<string, string>) => new Map(Object.entries(o).map(([k, v]) => [k, Buffer.from(v)]));
    expect(riskyChanges(m({ "sdist/setup.py": "v2", "wheel/sitecustomize.py": "x" }), m({ "sdist/setup.py": "v1" }), { to: "2", from: "1" })).toEqual([
      "adds wheel/sitecustomize.py: sitecustomize (runs at every Python start)",
    ]);
  });

  it("keeps a big diff readable", async () => {
    const to = new Map([
      ["bin", Buffer.from([0, 1])],
      ["pyproject.toml", Buffer.from("x\n")],
      ["tests/a", Buffer.from("a\n")],
      ["z", Buffer.from("same but new\n")],
    ]);
    const from = new Map([["old", Buffer.from("gone\n")]]);
    const text = await contentsDiff(to, from, tmp(), 3);
    expect(text).toMatch(/A pyproject.toml\nA bin\nD old\nA z\nA tests\/a/);
    expect(text).toContain("=== bin: binary, 0 -> 2 bytes");
    expect(text).toContain("(2 more changed files not shown)");
    const many = new Map(Array.from({ length: 301 }, (_, i) => [`f${i}`, Buffer.alloc(0)]));
    const long = await contentsDiff(many, new Map(), tmp(), 1);
    expect(long).toContain("... and 1 more");
    expect(long).toContain("(no text difference)");
  });
});

describe("archives", () => {
  it("rejects damaged ones", () => {
    const bad = Buffer.alloc(512, "x");
    bad.write("77777777777\0", 124);
    expect(() => readTarGz(gzipSync(bad))).toThrow("damaged tar archive");
    expect(() => readZip(Buffer.from("nope"))).toThrow("damaged zip archive");
    const z = zip({ a: "1" });
    z.writeUInt32LE(3, z.length - 22 + 16);
    expect(() => readZip(z)).toThrow("damaged zip archive");
    expect(() => readZip(zip({ a: "1" }, 12))).toThrow("zip compression method 12 is not supported");
  });

  it("uses long names from GNU and pax headers", () => {
    const entry = (type: string, name: string, body: string) => {
      const h = Buffer.alloc(512);
      h.write(name, 0);
      h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124);
      h.write(type, 156);
      const b = Buffer.alloc(body.length ? 512 : 0);
      b.write(body);
      return Buffer.concat([h, b]);
    };
    const tar = gzipSync(
      Buffer.concat([
        entry("L", "l", "long/gnu\0"),
        entry("0", "short", "1"),
        entry("x", "p", "17 path=long/pax\n"),
        entry("0", "short", "2"),
        entry("g", "g", "z"),
        entry("x", "p", "nothing"),
        entry("5", "dir", ""),
        entry("0", "plain", ""),
      ]),
    );
    expect([...readTarGz(tar)].map(([n, b]) => [n, b.toString()])).toEqual([
      ["long/gnu", "1"],
      ["long/pax", "2"],
      ["plain", ""],
    ]);
  });
});

describe("GuardDog", () => {
  it("reads scores, old counts and failures", () => {
    expect(parseGuardDog("nope")).toEqual({ ok: false, error: "no JSON result" });
    expect(parseGuardDog("{}")).toEqual({ ok: false, error: "unexpected result format" });
    expect(parseGuardDog('{"issues":0,"errors":{"r1":1}}')).toEqual({ ok: false, error: "1 rule(s) failed: r1" });
    expect(parseGuardDog('log {"issues":2,"results":{"exfil":{}}}')).toMatchObject({ ok: true, risks: ["exfil"] });
    const g = parseGuardDog('{"risk_score":{"score":8,"label":"high"},"risks":[{"severity":"high","threat_rule":"net","file_path":"a.js"}]}');
    expect(guardDogSignal(g)).toBe("GuardDog risk 8/10: high net in a.js");
    expect(guardDogSignal({ ok: true, score: 1, risks: ["x"] })).toBeNull();
    expect(guardDogSignal({ ok: true, risks: [] })).toBeNull();
    expect(guardDogSignal({ ok: true, risks: ["x"] })).toBe("GuardDog matches: x");
    expect(guardDogSignal({ ok: true, score: 9, risks: [] })).toBe("GuardDog risk 9/10: see guarddog");
    expect(guardDogSignal({ ok: false, error: "e" })).toBe("GuardDog could not check it: e");
  });

  it("scans plain package names only", async () => {
    expect(await guardDogScan({ ...npm, name: "../x" })).toMatchObject({ error: "unexpected package name or version" });
    programs.set("guarddog", () => '{"issues":0}');
    const p = { ecosystem: "go" as const, name: "example.com/m", version: "1.0.0" };
    expect(await guardDogScan(p)).toMatchObject({ ok: true });
    await guardDogScan(p);
    expect(ran.filter((r) => r.cmd === "guarddog").map((r) => r.args.slice(0, 5))).toEqual([["go", "scan", "example.com/m", "--version", "v1.0.0"]]);
    programs.set("guarddog", () => ({ exitCode: 2, stderr: "boom" }));
    expect(await guardDogScan({ ...p, name: "example.com/n" })).toEqual({ ok: false, error: "exit 2: boom" });
  });

  it("scans the file levi checked, and reports only what the version in use did not have", async () => {
    const file = (v: string) => tarGz({ [`dogs-${v}/src/lib.rs`]: v });
    const reply = (b: Buffer) => () => new Response(new Uint8Array(b));
    stubFetch(
      ["1.0.0", "1.1.0", "1.2.0"].flatMap((v): Array<[RegExp, unknown]> => [
        [new RegExp(`static.*${v}`), reply(file(v))],
        [new RegExp(`api.*${v}`), { version: { checksum: sha(file(v)) } }],
      ]),
    );
    const risk = (name: string, v: string) => ({ name, severity: "high", file_path: null, threat_location: `dogs-${v}/src/lib.rs:2` });
    programs.set("guarddog", (args, o) => {
      const text = gunzipSync(readFileSync(args[2]!)).toString("latin1");
      const v = /dogs-(\d\.\d\.\d)/.exec(text)![1]!;
      expect(o.env?.TMPDIR).toBe(path.join(path.dirname(args[2]!), "tmp"));
      return JSON.stringify({ risk_score: { score: v === "1.1.0" ? 6 : 8, label: "x" }, risks: [risk("exec", v), ...(v === "1.2.0" ? [risk("exfil", v)] : [])] });
    });
    const at = (version: string, from?: string) => guardDogCheck({ ecosystem: "cargo", name: "dogs", version, ...(from ? { from } : {}) });
    expect(guardDogSignal(await at("1.2.0"))).toBe("GuardDog risk 8/10: high exec in src/lib.rs; high exfil in src/lib.rs");
    expect(guardDogSignal(await at("1.2.0", "1.0.0"))).toBe("GuardDog risk 8/10, new since 1.0.0: high exfil in src/lib.rs");
    expect(guardDogSignal(await at("1.1.0", "1.0.0"))).toBeNull();
    expect(guardDogSignal(await at("1.0.0", "1.1.0"))).toBe("GuardDog risk went from 6 to 8 out of 10");
    expect(ran.filter((r) => r.cmd === "guarddog").every((r) => r.args[0] === "crates")).toBe(true);
  });
});

describe("the gate", () => {
  const no = { ok: false as const, error: "down" };
  const old = "2020-01-01T00:00:00Z";
  const ev = (o: Partial<Evidence>): Evidence => ({
    package: npm,
    collectedAt: "",
    osv: { ok: true, ids: [], malicious: [] },
    ghsa: no,
    socket: no,
    depsDev: no,
    registry: { ok: true, publishedAt: old },
    ...o,
  });
  const gate = (o: Partial<Evidence>, policy: object = {}, c: object = {}) => evaluate({ ...npm, reason: "transitive", ...c }, ev(o), DepPolicy.parse(policy));
  const alert = (o: object) => ({ socket: { ok: true as const, alerts: [{ type: "odd", ...o }] } });

  it("blocks on any malware signal", () => {
    expect(gate(alert({ type: "malware" })).reasons).toEqual(["Socket alert malware"]);
    expect(gate(alert({ type: "malware", severity: "high" })).reasons).toEqual(["Socket alert malware (high)"]);
    expect(gate(alert({ action: "error" })).reasons).toEqual(["Socket org policy blocks alert odd"]);
    expect(gate(alert({ severity: "critical", category: "supplyChainRisk" })).verdict).toBe("block");
    expect(gate({ ghsa: { ok: true, malware: [{ id: "GHSA-m", summary: "" }] } }).verdict).toBe("block");
  });

  it("sends weaker signals to review", () => {
    const signals = (...a: Parameters<typeof gate>) => gate(...a).signals.join("; ");
    const review = DepPolicy.parse({}).socket.reviewAlerts[0]!;
    expect(signals(alert({ type: review }))).toBe(`Socket alert ${review}`);
    expect(signals(alert({ type: review, severity: "low" }))).toBe(`Socket alert ${review} (low)`);
    expect(signals({ registry: { ok: true, publishedAt: old, installScripts: ["install"] } })).toContain("new dependency runs install script(s): install");
    expect(signals({ registry: { ok: true, publishedAt: old, maintainersAdded: ["eve"] } })).toContain("maintainers added: eve");
    const dd = { ok: true as const, provenance: false, deprecated: true, scorecard: 1 };
    expect(signals({ depsDev: dd }, { requireProvenance: ["npm"] })).toBe("OpenSSF Scorecard 1.0 < 4; no provenance attestation; version is deprecated");
    expect(signals({ registry: { ok: true, publishedAt: new Date().toISOString() } }, {}, { fromMalicious: true })).toContain("but it fixes a malicious current version");
    expect(gate({ osv: no })).toMatchObject({ verdict: "allow", signals: ["OSV unavailable: down"] });
    expect(gate({ registry: { ok: true } })).toMatchObject({ verdict: "review", signals: ["publish date unknown"] });
    expect(gate({ ...alert({ type: review }) }, { trusted: ["npm:@scope/x"] }).verdict).toBe("allow");
  });

  it("weighs Tariff, publisher, provenance and package contents", () => {
    const signals = (...a: Parameters<typeof gate>) => gate(...a).signals.join("; ");
    const tariff = { ok: true as const, vulns: [], malicious: [] as string[], knownExploited: [] as string[], maxEpss: null };
    expect(gate({ tariff: { ...tariff, malicious: ["MAL-1"] } })).toMatchObject({ verdict: "block", reasons: ["malicious-package report (via Tariff): MAL-1"] });
    expect(signals({ tariff: { ...tariff, knownExploited: ["CVE-1"] } })).toContain("known-exploited CVE-1 (CISA KEV)");
    expect(gate({ registry: { ok: false, error: "npm: version 1.0.0 not found (unpublished?)" } }).reasons).toContain("version is not on the registry (unpublished or yanked)");
    expect(signals({ registry: { ok: true, publishedAt: old, publisher: "eve", previousPublisher: "ann" } })).toContain("published by eve, previous version by ann");
    expect(signals({ depsDev: { ok: true, provenance: false }, previous: { ok: true, provenance: true } as never }, {}, { from: "0.9.0" })).toContain(
      "provenance disappeared: 0.9.0 was published with an attestation, 1.0.0 was not",
    );
    expect(signals({ contents: { ok: true, changes: ["adds x.pth"] }, guarddog: { ok: true, risks: ["exfil"] } })).toMatch(/package adds x.pth.*GuardDog matches: exfil/);
    expect(signals({ contents: { ok: false, error: "too big" }, guarddog: { ok: true, risks: [] } })).toContain("package contents not compared: too big");
  });

  it("holds when it knows nothing or Socket is required", () => {
    expect(gate({ osv: no, registry: no }).reasons).toEqual(["no supply-chain source could be reached"]);
    expect(gate({}, { requireSocket: true }).verdict).toBe("hold");
  });
});

describe("lockfiles", () => {
  const parse = (file: string, text: string) =>
    LOCKFILES.find((l) => l.file === file)!
      .parse(text)
      .map((p) => `${p.name}@${p.version}`);

  it("reads every format", () => {
    expect(parse("package-lock.json", JSON.stringify({ dependencies: { a: { version: "1", dependencies: { b: { version: "2" } } }, l: { version: "file:../l" } } }))).toEqual(["a@1", "b@2"]);
    expect(parse("package-lock.json", "{}")).toEqual([]);
    expect(parse("pnpm-lock.yaml", "")).toEqual([]);
    // pnpm's own packages come in a document of their own, and count too.
    expect(parse("pnpm-lock.yaml", "---\npackages:\n  '@pnpm/exe@12.0.0': {}\n---\npackages:\n  a@1.0.0: {}\n")).toEqual(["@pnpm/exe@12.0.0", "a@1.0.0"]);
    expect(() => parse("pnpm-lock.yaml", "packages: {}\n---\na: [")).toThrow();
    expect(parse("pnpm-lock.yaml", "packages:\n  /a@1.0.0: {}\n  '@s/b@2.0.0(p@1)': {}\n  odd: {}\n")).toEqual(["a@1.0.0", "@s/b@2.0.0"]);
    expect(parse("yarn.lock", '# yarn\n__metadata:\n  version: 8\n\n"@s/a@npm:^1", "@s/a@npm:^2":\n  version: 1.2.0\n\nb@^1:\n  version "1.0.0"\nplain:\n  version "3"\n')).toEqual([
      "@s/a@1.2.0",
      "b@1.0.0",
      "plain@3",
    ]);
    expect(parse("Cargo.lock", '[[package]]\nname = "a"\nversion = "1"\n[[package]]\nname = "x"\n')).toEqual(["a@1"]);
    expect(parse("go.sum", "m v1.0.0 h1:x\nm v1.0.0/go.mod h1:y\n")).toEqual(["m@1.0.0"]);
    expect(parse("Gemfile.lock", "GEM\n  specs:\n    rails (7.0-x86)\n      dep (1)\nPLATFORMS\n  ruby\n")).toEqual(["rails@7.0"]);
    expect(parse("composer.lock", JSON.stringify({ packages: [{ name: "a/b", version: "v1" }, {}] }))).toEqual(["a/b@1"]);
    expect(parse("composer.lock", JSON.stringify({ "packages-dev": [{ name: "c/d", version: "2" }] }))).toEqual(["c/d@2"]);
    expect(parse("packages.lock.json", JSON.stringify({ dependencies: { net8: { A: { resolved: "1" }, B: {} } } }))).toEqual(["A@1"]);
    expect(parse("packages.lock.json", "{}")).toEqual([]);
  });

  it("reads only the files asked for, and compares", () => {
    const d = tmp();
    write(d, { "go.sum": "m v1.0.0 h1:x\n", "package-lock.json": "{" });
    expect(readLockfiles(d, ["go.sum"])).toHaveLength(1);
    const p = (name: string, version: string) => ({ ecosystem: "npm" as const, name, version });
    expect(lockDiff([p("a", "1"), p("a", "2")], [p("a", "2"), p("a", "3"), p("b", "1")])).toEqual({ added: [p("b", "1")], changed: [{ ...p("a", "3"), from: "1,2" }] });
  });

  it("knows where locked packages come from", () => {
    const get = (f: string, t: string) => lockedPackages(f, t).map((p) => [p.name, p.version, p.elsewhere]);
    expect(
      get(
        "package-lock.json",
        JSON.stringify({ dependencies: { a: { version: "1", resolved: "https://registry.npmjs.org/a", dependencies: { b: { version: "1", resolved: "https://x.example/b" } } } } }),
      ),
    ).toEqual([
      ["a", "1", undefined],
      ["b", "1", "x.example"],
    ]);
    expect(
      get(
        "pnpm-lock.yaml",
        "packages:\n  a@1.0.0:\n    resolution: {integrity: x}\n  g@https://codeload.example/g:\n    version: 2.0.0\n    resolution: {type: git, repo: r}\n  t@1.0.0:\n    resolution: {tarball: 'https://t.example/t.tgz'}\n  noat: {}\n",
      ).map((x) => x[2]),
    ).toEqual([undefined, "git", "t.example"]);
    expect(
      get(
        "uv.lock",
        '[[package]]\nname = "a"\nversion = "1"\nsource = { registry = "https://pypi.org/simple" }\n[[package]]\nname = "g"\nversion = "1"\nsource = { git = "https://h/g" }\n[[package]]\nname = "u"\nversion = "1"\nsource = { url = "https://u.example/u.whl" }\n[[package]]\nname = "me"\nversion = "1"\nsource = { editable = "." }\n[[package]]\nname = "n"\n',
      ),
    ).toEqual([
      ["a", "1", undefined],
      ["g", "1", "git"],
      ["u", "1", "u.example"],
    ]);
    expect(
      get(
        "poetry.lock",
        '[[package]]\nname = "a"\nversion = "1"\n[[package]]\nname = "g"\nversion = "1"\n[package.source]\ntype = "git"\nurl = "https://h/g"\n[[package]]\nname = "l"\nversion = "1"\n[package.source]\ntype = "legacy"\nurl = "https://p.example/simple"\n',
      ).map((x) => x[2]),
    ).toEqual([undefined, "git", "another source"]);
    expect(get("Cargo.lock", '[[package]]\nname = "g"\nversion = "1"\nsource = "git+https://h/g"\n[[package]]\nname = "o"\nversion = "1"\nsource = "registry+https://other"\n')).toEqual([
      ["g", "1", "git"],
      ["o", "1", "another registry"],
    ]);
    expect(get("yarn.lock", '"a@npm:1":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n\nb@1:\n  version "1.0.0"\n  resolved "https://b.example/b.tgz"\n').map((x) => x[2])).toEqual([
      undefined,
      "b.example",
    ]);
  });

  it("sorts files into readable and not, and fails on empty results", () => {
    expect(lockKind("a/go.sum")).toBe("read");
    expect(lockKind("bun.lockb")).toBe("unreadable");
    expect(lockKind("README.md")).toBeNull();
    expect(lockedPackages("requirements-dev.txt", "Flask==2.0 # x\n-r other\n")).toEqual([{ ecosystem: "pypi", name: "Flask", version: "2.0" }]);
    expect(() => lockedPackages("README.md", "")).toThrow("no parser for README.md");
    expect(() => lockedPackages("go.sum", "x\n".repeat(2000))).toThrow("no packages found in a file that is not empty");
    const a = lockedPackages("Gemfile.lock", "GEM\n  specs:\n    a (1)\n");
    expect(compareLocks(new Map([["Gemfile.lock", a]]), new Map([["Gemfile.lock", a]]))).toMatchObject({ packages: [] });
  });
});

describe("outdated packages from the registries", () => {
  it("finds direct dependencies in every manifest", () => {
    const d = tmp();
    write(d, {
      "requirements.txt": "-r x\n# c\nFlask[async]==2.0\nflask==3\n",
      "pyproject.toml": 'dependencies = ["Requests==2.0", "rich"]\n[tool.poetry.dependencies]\npython = "^3"\nDjango = "^4"\n',
      Gemfile: 'gem "rails"\n',
      "composer.json": '{"require":{"php":"8","a/b":"1"}}',
    });
    const got = directDependencies(d);
    expect([...got.pypi!]).toEqual([
      ["flask", "2.0"],
      ["requests", "2.0"],
      ["rich", undefined],
      ["django", undefined],
    ]);
    expect([...got.rubygems!.keys()]).toEqual(["rails"]);
    expect([...got.packagist!.keys()]).toEqual(["a/b"]);
    expect(directDependencies("/nonexistent")).toEqual({});
    write(d, { "composer.json": "{" });
    expect(directDependencies(d).packagist).toBeUndefined();
  });

  it("lists published versions", async () => {
    const urls = stubFetch([
      [/pypi/, { releases: { "1.0": [{}], "2.0": [{ yanked: true }], "3.0": [] } }],
      [/crates/, '{"vers":"1.0.0"}\n{"vers":"1.1.0","yanked":true}\n'],
      [/rubygems/, [{ number: "1.0" }, { number: "2.0.pre", prerelease: true }]],
      [/packagist/, { packages: { "a/b": [{ version: "v1.0" }] } }],
    ]);
    expect(await registryVersions("pypi", "x")).toEqual(["1.0"]);
    for (const n of ["ab", "abc", "Serde"]) expect(await registryVersions("cargo", n)).toEqual(["1.0.0"]);
    expect(urls.slice(1).map((u) => new URL(u).pathname)).toEqual(["/2/ab", "/3/a/abc", "/se/rd/serde"]);
    expect(await registryVersions("rubygems", "x")).toEqual(["1.0"]);
    expect(await registryVersions("packagist", "a/b")).toEqual(["1.0"]);
    expect(await registryVersions("packagist", "../x")).toBeNull();
    expect(await registryVersions("packagist", "c/d")).toBeNull();
    expect(await registryVersions("npm", "x")).toBeNull();
    stubFetch([[/./, 404]]);
    for (const e of ["pypi", "cargo", "rubygems", "packagist"] as const) expect(await registryVersions(e, "a/b")).toBeNull();
    stubFetch([]);
    expect(await registryVersions("pypi", "x")).toBeNull();
  });

  it("proposes the newest version in the same line", async () => {
    const d = tmp();
    write(d, { "requirements.txt": "a==1.0\nb\nc==1.0\nd==9.0\n" });
    stubFetch([
      [/\/c\//, 404],
      [/pypi/, { releases: { "1.5": [{}], "2.0": [{}] } }],
    ]);
    expect(await registryOutdated(d, false)).toEqual({ candidates: [{ ecosystem: "pypi", name: "a", version: "1.5", from: "1.0", reason: "outdated" }], unknown: ["pypi:c"] });
  });
});
