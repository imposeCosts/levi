import { symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { depsSbom, depsSearch, matches, parseQuery, readQueries } from "../src/commands/deps-search.js";
import { sbomCoverage } from "../src/deps/inventory.js";
import { diffLists, parsePurl, readSbom } from "../src/deps/sbom.js";
import { capture, isolate, repo, tmp, write } from "./support.js";

isolate();
const lock = (pkgs: Record<string, string>) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: { "": {}, ...Object.fromEntries(Object.entries(pkgs).map(([n, version]) => [`node_modules/${n}`, { version, resolved: `https://registry.npmjs.org/${n}/-/x-${version}.tgz` }])) },
  });
const cdx = (purls: string[], extra: object = {}) =>
  JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", metadata: { timestamp: "2026-12-01T00:00:00Z" }, components: purls.map((purl) => ({ purl })), ...extra });
let io: ReturnType<typeof capture>;
beforeEach(() => {
  io = capture();
});

describe("reading SBOMs", () => {
  it("parses purls of every kind", () => {
    expect(parsePurl("pkg:npm/%40scope/a@1.0.0")).toEqual({ type: "npm", name: "@scope/a", version: "1.0.0" });
    expect(parsePurl("pkg:npm/@scope/a")).toEqual({ type: "npm", name: "@scope/a" });
    expect(parsePurl("pkg:maven/org.x/lib@2?type=jar#p")).toEqual({ type: "maven", name: "org.x:lib", version: "2" });
    expect(parsePurl("pkg:deb/debian/openssl@3.0-1%2Bb1?arch=amd64")).toEqual({ type: "deb", name: "debian/openssl", version: "3.0-1+b1" });
    expect(parsePurl("lodash")).toBeNull();
    expect(parsePurl("pkg:npm/%zz@1")).toEqual({ type: "npm", name: "%zz", version: "1" });
  });

  it("reads CycloneDX with nested parts, and SPDX", () => {
    const nested = readSbom(JSON.stringify({ bomFormat: "CycloneDX", components: [{ purl: "pkg:npm/a@1", components: [{ purl: "pkg:npm/b@2" }] }, { name: "os" }] }));
    expect(nested.packages.map((p) => p.name)).toEqual(["a", "b"]);
    expect(nested.unnamed).toBe(1);
    const spdx = readSbom(JSON.stringify({ spdxVersion: "SPDX-2.3", packages: [{ externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:pypi/x@1" }] }, {}] }));
    expect(spdx).toMatchObject({ format: "SPDX-2.3", packages: [{ type: "pypi", name: "x", version: "1" }], unnamed: 1 });
  });

  it("does not take another document for an empty SBOM", () => {
    for (const t of ["{}", "null", "[]", '{"components":[]}']) expect(() => readSbom(t), t).toThrow("not a CycloneDX or SPDX");
    expect(() => readSbom("{")).toThrow();
  });

  it("compares by package, not by spelling", () => {
    const l = (type: string, name: string, version: string) => ({ type, name, version });
    expect(
      diffLists(
        [l("pypi", "My_Pkg", "1"), l("golang", "x.io/a", "v1.0.0"), l("npm", "gone", "1"), l("npm", "two", "1")],
        [l("pypi", "my-pkg", "1"), l("golang", "x.io/a", "1.0.0"), l("npm", "new", "1"), l("npm", "two", "1"), l("npm", "two", "2")],
      ),
    ).toEqual({
      added: [l("npm", "new", "1")],
      removed: [l("npm", "gone", "1")],
      changed: [{ type: "npm", name: "two", from: ["1"], to: ["1", "2"] }],
    });
  });
});

describe("levi deps search", () => {
  it("understands what incident reports write", () => {
    expect(parseQuery("@s/a@1.0.0")).toMatchObject({ name: "@s/a", version: "1.0.0" });
    expect(parseQuery("npm:lodash@==4")).toMatchObject({ type: "npm", name: "lodash", version: "4" });
    expect(parseQuery("go:x.io/a")).toMatchObject({ type: "golang", name: "x.io/a" });
    expect(parseQuery("org.x:lib@2")).toMatchObject({ name: "org.x:lib", version: "2" });
    expect(parseQuery("org.x:lib@2").type).toBeUndefined();
    for (const bad of ["", "a b", "a@", "a@^y", "a@1 2", "pkg:"]) expect(() => parseQuery(bad), bad).toThrow();
    expect(readQueries('# list\nname,versions\n"a@1",x\r\n\nb # why\n')).toEqual(["name", "a@1", "b"]);
    expect(matches(parseQuery("@s/*"), { type: "npm", name: "@s/b", version: "1" })).toBe(true);
    expect(matches(parseQuery("My.Pkg"), { type: "pypi", name: "my-pkg", version: "1" })).toBe(true);
    expect(matches(parseQuery("pypi:lodash"), { type: "npm", name: "lodash", version: "1" })).toBe(false);
  });

  it("finds transitive packages in lockfiles, SBOMs and other repositories", async () => {
    const root = repo({ "app/package-lock.json": lock({ "evil-dep": "1.0.1", ok: "2.0.0" }), "release/app.cdx.json": cdx(["pkg:deb/debian/xz-utils@5.6.0"]) });
    const other = tmp();
    write(other, { "poetry.lock": '[[package]]\nname = "Evil-Dep"\nversion = "3"\n', "node_modules/x/package-lock.json": lock({ "evil-dep": "9.9.9" }) });
    expect(await depsSearch(root, ["evil-dep", "debian/xz-utils@5.6.0", "absent"], { repo: [other], json: true })).toBe(2);
    const r = JSON.parse(io.out());
    expect(r.hits.map((h: { type: string; version: string; file: string }) => `${h.type} ${h.version} ${h.file}`).sort()).toEqual([
      "deb 5.6.0 release/app.cdx.json",
      "npm 1.0.1 app/package-lock.json",
      "pypi 3 poetry.lock",
    ]);
  });

  it("says no only when it looked everywhere", async () => {
    const clean = repo({ "package-lock.json": lock({ a: "1.0.0" }) });
    expect(await depsSearch(clean, ["b"], {})).toBe(0);
    expect(await depsSearch(clean, ["a@2.0.0"], {})).toBe(0);
    // Unreadable, unsupported, linked, or no lockfile at all: not a "no".
    expect(await depsSearch(repo({ "package-lock.json": "{", "x.cdx.json": "{}" }), ["b"], {})).toBe(1);
    expect(await depsSearch(repo({ "bun.lockb": "x" }), ["b"], {})).toBe(1);
    expect(await depsSearch(repo({ "package.json": '{"dependencies":{"b":"1"}}' }), ["b"], {})).toBe(1);
    expect(await depsSearch(repo(), ["b"], {})).toBe(1);
    const outside = tmp();
    writeFileSync(path.join(outside, "l.json"), lock({ b: "1" }));
    const linked = tmp();
    symlinkSync(path.join(outside, "l.json"), path.join(linked, "package-lock.json"));
    expect(await depsSearch(linked, ["b"], {})).not.toBe(2);
    expect(io.out() + io.err()).toMatch(/not searched: .*package-lock\.json/);
  });

  it("refuses unclear requests", async () => {
    const root = repo({ "list.txt": "# nothing\n" });
    await expect(depsSearch(root, [], { file: "list.txt" })).rejects.toThrow("name at least one package");
    await expect(depsSearch(root, ["a"], { repo: ["missing"] })).rejects.toThrow("not a directory");
  });
});

describe("levi deps sbom", () => {
  it("compares two files, and one with the lockfiles", async () => {
    const root = repo({
      "package-lock.json": lock({ a: "1.0.0", b: "2.0.0" }),
      "old.cdx.json": cdx(["pkg:npm/a@1.0.0", "pkg:deb/debian/libc6@2"]),
      "new.cdx.json": cdx(["pkg:npm/a@1.1.0", "pkg:deb/debian/libc6@2"]),
    });
    expect(await depsSbom(root, "old.cdx.json", "new.cdx.json", {})).toBe(2);
    expect(io.out() + io.err()).toContain("npm:a 1.0.0 → 1.1.0");
    expect(await depsSbom(root, "old.cdx.json", "old.cdx.json", {})).toBe(0);
    expect(await depsSbom(root, "old.cdx.json", undefined, { json: true })).toBe(2);
    expect(io.out()).toContain('"name": "b"');
    expect(io.out()).not.toContain("libc6");
    await expect(depsSbom(root, "package-lock.json", undefined, {})).rejects.toThrow("not a CycloneDX");
  });

  it("measures what the project's SBOM covers", () => {
    const root = repo({ "package-lock.json": lock({ a: "1.0.0", b: "2.0.0" }) });
    expect(sbomCoverage(root)).toBeNull();
    write(root, { ".levi/sbom.cdx.json": cdx(["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]) });
    expect(sbomCoverage(root)).toMatchObject({ covered: 1, total: 2 });
    write(root, { ".levi/sbom.cdx.json": "{}" });
    expect(sbomCoverage(root)?.error).toContain("not a CycloneDX");
  });
});
