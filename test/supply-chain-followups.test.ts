import { readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { depsDiff } from "../src/commands/deps-diff.js";
import { depsSearch, matches, parseQuery, readQueries } from "../src/commands/deps-search.js";
import { applyUpdate } from "../src/deps/apply.js";
import { listedPackages, lockKind, readLock } from "../src/deps/lock-sources.js";
import { readLockfiles } from "../src/deps/lockfile.js";
import { type ManifestChange, manifestChange } from "../src/deps/manifests.js";
import { parseRange, satisfies } from "../src/deps/ranges.js";
import { signSbom, verifySbom } from "../src/deps/sbom-sign.js";
import { markUsage } from "../src/deps/usage.js";
import { gitlabIdentity, gitlabRepoOf, resetNpmKeys, verifyImage, verifyPackage } from "../src/deps/verify.js";
import { homePackageSettings } from "../src/detect/home-packages.js";
import { registryOfToken } from "../src/detect/publish-checks.js";
import { ledgerReport } from "../src/report/markdown.js";
import { runGithubControls } from "../src/scanners/github.js";
import { gitlabRemote, QUERY, runGitlabControls } from "../src/scanners/gitlab.js";
import { imageAttestation } from "../src/scanners/image.js";
import { parseOsvScannerJson } from "../src/scanners/normalize.js";
import { capture, commit, finding, git, isolate, programs, ran, repo, stubFetch, tmp, write } from "./support.js";
import { registries } from "./registry-world.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
let io: ReturnType<typeof capture>;
beforeEach(() => {
  programs.clear();
  ran.length = 0;
  resetNpmKeys();
  io = capture();
});

const BUN = `{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "x", "dependencies": { "a": "^1", }, }, },
  "packages": {
    "a": ["a@1.0.0", "", { "dependencies": { "b": "1" } }, "sha512-aa=="],
    "alias": ["@s/real@2.0.0", "https://npm.corp.example/", {}, "sha512-bb=="],
    "g": ["g@github:o/g#abc", { }, "o-g-abc"],
    "own": ["own@workspace:packages/own"],
    "odd": ["odd@1.0.0", "", { "description": "keeps ,] and ,}" }, "sha512-cc=="],
  },
}`;

describe("more lockfiles", () => {
  it("reads bun.lock, with where packages come from", () => {
    const r = readLock("bun.lock", BUN);
    expect(r.packages.map((p) => [p.name, p.version, p.elsewhere])).toEqual([
      ["a", "1.0.0", undefined],
      ["@s/real", "2.0.0", "npm.corp.example"],
      ["g", "github:o/g#abc", "git"],
      ["odd", "1.0.0", undefined],
    ]);
    expect(r.local).toEqual(["own"]);
    for (const bad of ["{}", '{"packages":{"a":1}}', "{"]) expect(() => readLock("bun.lock", bad), bad).toThrow();
  });
  it("reads the Python ones", () => {
    const pip = JSON.stringify({
      _meta: {
        sources: [
          { name: "corp", url: "https://u:secret@pypi.corp.example/simple" },
          { name: "pypi", url: "https://pypi.org/simple" },
        ],
      },
      default: { a: { version: "==1.0", index: "pypi" }, b: { version: "==2" }, own: { path: "." } },
      develop: { g: { git: "https://x.example/g", ref: "abc" } },
    });
    expect(readLock("Pipfile.lock", pip).packages.map((p) => [p.name, p.version, p.elsewhere])).toEqual([
      ["a", "1.0", undefined],
      ["b", "2", "pypi.corp.example"],
      ["g", "abc", "git"],
    ]);
    const pdm = '[[package]]\nname = "a"\nversion = "1"\nfiles = [\n    {url = "https://evil.example/a"},\n]\n\n[[package]]\nname = "g"\nversion = "2"\ngit = "https://x.example/g"\n';
    expect(readLock("pdm.lock", pdm).packages).toMatchObject([
      { name: "a", version: "1" },
      { name: "g", elsewhere: "git" },
    ]);
    const py =
      '[[packages]]\nname = \'a\'\nversion = \'1\'\nwheels = [{ url = "https://files.pythonhosted.org/a.whl" }]\n\n[[packages]]\nname = "b"\nversion = "2"\n[[packages.wheels]]\nurl = "https://evil.example/b.whl"\n';
    expect(readLock("req/pylock.dev.toml", py).packages.map((p) => [p.name, p.elsewhere])).toEqual([
      ["a", undefined],
      ["b", "evil.example"],
    ]);
  });
  it("reads Gradle's, and lists ecosystems it cannot gate", () => {
    expect(readLock("app/gradle.lockfile", "# c\norg.x:lib:1.2.Final=compileClasspath\nempty=annotationProcessor\n").packages).toEqual([
      { ecosystem: "maven", name: "org.x:lib", version: "1.2.Final" },
    ]);
    expect(() => readLock("gradle.lockfile", "<<<<<<< HEAD\n")).toThrow();
    const names = (f: string, t: string) => listedPackages(f, t).map((p) => `${p.type}:${p.name}@${p.version}`);
    expect(names("mix.lock", '%{\n  "plug": {:hex, :plug, "1.2.3", "h", [:mix], []},\n  "g": {:git, "https://x/g.git", "abc", []},\n}')).toEqual(["hex:plug@1.2.3", "hex:g@abc"]);
    expect(names("Podfile.lock", 'PODS:\n  - A/Core (1.0.0):\n    - B (~> 2)\n  - A/Ext (1.0.0)\n  - "B+C (2.0)"\n\nDEPENDENCIES:\n  - Z (1)\n')).toEqual(["cocoapods:A@1.0.0", "cocoapods:B+C@2.0"]);
    expect(names("pubspec.lock", 'packages:\n  http:\n    source: hosted\n    version: "1.0.0"\n  own:\n    source: path\n    version: "1"\n')).toEqual(["pub:http@1.0.0"]);
    for (const pin of [
      '{"pins":[{"location":"https://github.com/o/r.git","state":{"version":"1.0.0"}}]}',
      '{"object":{"pins":[{"repositoryURL":"git@github.com:o/r.git","state":{"version":"1.0.0"}}]}}',
    ])
      expect(names("Package.resolved", pin)).toEqual(["swift:github.com/o/r@1.0.0"]);
    expect([lockKind("mix.lock"), lockKind("bun.lockb"), lockKind("bun.lock"), lockKind("constructor")]).toEqual(["listed", "unreadable", "read", null]);
  });
  it("gates what an update changes in them, and refuses the binary one", async () => {
    const d = tmp();
    write(d, { "bun.lock": BUN });
    expect(readLockfiles(d).map((p) => p.name)).toEqual(["a", "@s/real", "g", "odd"]);
    const b = tmp();
    write(b, { "package.json": '{"dependencies":{"x":"1"}}', "bun.lockb": "\0" });
    programs.set("bun", () => "");
    expect(await applyUpdate(b, { ecosystem: "npm", name: "x", version: "2.0.0", reason: "vulnerable" } as never)).toMatchObject({
      applied: false,
      detail: expect.stringContaining("bun.lockb cannot be read"),
    });
    expect(ran.some((r) => r.cmd === "bun")).toBe(false);
  });
});

describe("version ranges", () => {
  const yes = (type: string, range: string, ...vs: string[]) => vs.forEach((v) => expect(satisfies(type, v, parseRange(range)), `${v} in ${range}`).toBe(true));
  const no = (type: string, range: string, ...vs: string[]) => vs.forEach((v) => expect(satisfies(type, v, parseRange(range)), `${v} in ${range}`).toBe(false));
  it("understands how advisories and manifests write them", () => {
    yes("npm", ">=1.2 <2", "1.2.0", "1.10.0", "2.0.0-rc.1");
    no("npm", ">=1.2 <2", "1.1.9", "2.0.0", "1.2.0-beta");
    yes("npm", ">= 1.2, < 2", "1.9");
    yes("npm", "^1.2.3", "1.9.0");
    no("npm", "^1.2.3", "2.0.0", "2.0.0-alpha", "1.2.2");
    yes("npm", "^0.2.3", "0.2.9");
    no("npm", "^0.2.3", "0.3.0");
    yes("npm", "~1.2", "1.2.9");
    no("npm", "~1.2", "1.3.0");
    yes("npm", "1.x || 3.0.0 - 3.2", "1.5", "3.1.0");
    no("npm", "1.x || 3.0.0 - 3.2", "2.0.0", "3.3");
    no("npm", "<2.0.0-0", "2.0.0");
    yes("pypi", "~=1.4.2", "1.4.9");
    no("pypi", "~=1.4.2", "1.5");
    yes("pypi", ">=1.0,!=1.5", "1.0.post1", "1!0.1");
    no("pypi", ">=1.0,!=1.5", "1.5.0", "1.0rc1", "1.0.dev3");
    yes("gem", "~> 1.2", "1.9");
    yes("maven", "[1.0,2.0),[3.0,)", "1.0", "1.0.Final", "3.1");
    no("maven", "[1.0,2.0),[3.0,)", "2.0", "1.0-alpha-1", "2.5");
    yes("golang", "<1.2.4", "v1.2.3+incompatible");
  });
  it("says it does not know, instead of no", () => {
    expect(satisfies("npm", "github:o/r#abc", parseRange("<2"))).toBeNull();
    expect(satisfies("deb", "5.6.1+really5.4.5-1", parseRange(">=5.6.0"))).toBeNull();
    // A Debian revision is not a pre-release: the affected xz must be found.
    yes("deb", ">=5.6.0 <5.6.2", "5.6.0-0.2", "5.6.1-1");
    for (const bad of ["^y", ">=", "[1,2,3]", "(,)", ">1.x", ""]) expect(() => parseRange(bad), bad).toThrow();
  });
  it("searches with them", async () => {
    expect(matches(parseQuery("lodash@<4.17.21"), { type: "npm", name: "lodash", version: "4.17.20" })).toBe(true);
    expect(parseQuery("maven:g:a@[1.0,2.0)")).toMatchObject({ type: "maven", name: "g:a", range: { text: "[1.0,2.0)" } });
    expect(readQueries('a@>=1,<2\nb@1.0,x,y\n"c@>=1, <2",note\nd@[1,2),[3,),note\ne,<script>\n')).toEqual(["a@>=1,<2", "b@1.0", "c@>=1, <2", "d@[1,2),[3,)", "e,<script>"]);
    const root = repo({ "bun.lock": BUN });
    expect(await depsSearch(root, ["a@>=1 <1.1"], {})).toBe(2);
    expect(await depsSearch(root, ["a@>=2"], {})).toBe(0);
    expect(await depsSearch(root, ["g@<2"], {})).toBe(1);
    expect(io.err() + io.out()).toContain("its version cannot be compared");
  });
});

describe("manifests without their lockfile", () => {
  const locks = (o: Record<string, Array<[string, string]>>, ecosystem = "npm") =>
    new Map(Object.entries(o).map(([f, p]) => [f, p.map(([name, version]) => ({ ecosystem: ecosystem as "npm", name, version }))]));
  const why = (r: ManifestChange) => r.held.map((h) => `${h.what} | ${h.why}`);
  const pkg = (deps: object) => JSON.stringify({ dependencies: deps });

  it("holds what the lockfile does not have", () => {
    const l = locks({ "package-lock.json": [["a", "1.5.0"]] });
    expect(manifestChange("package.json", pkg({ a: "^1.0.0" }), pkg({ a: "^1.2.0" }), l, []).held).toEqual([]);
    expect(why(manifestChange("package.json", pkg({ a: "^1.0.0" }), pkg({ a: "^2.0.0" }), l, []))).toEqual([
      "package.json: a | asks for ^2.0.0, but package-lock.json has 1.5.0: the lockfile was not updated",
    ]);
    expect(why(manifestChange("packages/x/package.json", null, pkg({ evil: "1.0.0", own: "1.0.0", w: "workspace:*" }), l, [], new Set(["own"])))).toEqual([
      "packages/x/package.json: evil | declared, but not in package-lock.json: the lockfile was not updated",
    ]);
    expect(why(manifestChange("package.json", pkg({ a: "^1" }), pkg({ a: "github:evil/a" }), l, []))[0]).toContain("declared from another place");
    expect(why(manifestChange("package.json", pkg({}), pkg({ b: "npm:a@^3" }), l, []))[0]).toContain("asks for ^3");
    // What was there before is not this change's fault; a broken manifest is.
    expect(manifestChange("package.json", pkg({ z: "1" }), pkg({ z: "1" }), l, []).held).toEqual([]);
    expect(why(manifestChange("package.json", pkg({}), "{", l, []))[0]).toContain("levi cannot read it");
  });
  it("holds when there is no lockfile, unless one is held already", () => {
    expect(why(manifestChange("package.json", null, pkg({ a: "1" }), new Map(), []))[0]).toContain("no lockfile fixes its version");
    expect(manifestChange("package.json", null, pkg({ a: "1" }), new Map(), ["bun.lockb"]).held).toEqual([]);
    // A lockfile of another ecosystem, or in another directory, covers nothing.
    expect(
      manifestChange("a/package.json", null, pkg({ a: "1" }), new Map([...locks({ "a/uv.lock": [["a", "1"]] }, "pypi"), ...locks({ "b/package-lock.json": [["a", "1"]] })]), []).held,
    ).toHaveLength(1);
  });
  it("reads the other manifests", () => {
    const held = (f: string, text: string, lock = "x", eco = "pypi") => manifestChange(f, null, text, locks({ [lock]: [["present", "1.0.0"]] }, eco), []).held.map((h) => h.what.split(": ")[1]);
    expect(
      held(
        "pyproject.toml",
        '[build-system]\nrequires = ["evil-build"]\n[project]\ndependencies = [\n  "present[x]>=1 ; python_version > \'3\'", # c\n  "evil @ https://evil.example/e.whl",\n]\n[project.optional-dependencies]\ndev = ["evil-dev"]\n[dependency-groups]\nt = ["evil-group", {include-group = "dev"}]\n[tool.poetry.dependencies]\npython = "^3"\nevil-poetry = { version = "^1", extras = ["a"] }\n',
        "uv.lock",
      ),
    ).toEqual(["evil", "evil-dev", "evil-group", "evil-build", "evil-poetry"]);
    expect(
      held(
        "Cargo.toml",
        '[package]\nname = "x"\n[dependencies]\npresent = "1"\nmine = { path = "../mine" }\nserde = { version = "2", package = "evil" }\n[target.\'cfg(unix)\'.dev-dependencies]\nevil2 = "1"\n',
        "Cargo.lock",
        "cargo",
      ),
    ).toEqual(["evil", "evil2"]);
    expect(held("go.mod", "module x\n\ngo 1.21\n\nrequire (\n\tpresent.io/x v1.0.0\n\tevil.io/x v1.0.0 // indirect\n)\nreplace old.io/x v1.0.0 => evil.io/x v1.0.0\n", "go.sum", "go")).toEqual([
      "present.io/x",
      "evil.io/x",
    ]);
    expect(held("Gemfile", 'gem "present", "~> 1.0"\ngem \'evil\', require: false\ngem "own", path: "x"\n', "Gemfile.lock", "rubygems")).toEqual(["evil"]);
    expect(held("composer.json", '{"require":{"php":"^8","ext-x":"*","v/evil":"^1"}}', "composer.lock", "packagist")).toEqual(["v/evil"]);
  });
  it("holds loose requirements, without printing addresses", () => {
    const r = manifestChange(
      "requirements.txt",
      "a==1\nflask>=2\n",
      "a==2\nflask>=2\nevil\nb==1.*\n--extra-index-url https://user:hunter2@pypi.corp.example/simple\ngit+https://tok:hunter2@x.example/y\n-r other.txt\n-e .\nc==1 --hash=sha256:aa\n",
      new Map(),
      [],
    );
    expect(r.held.map((h) => h.what)).toEqual(["requirements.txt: evil", "requirements.txt: b", "requirements.txt: --extra-index-url", "requirements.txt: a package from a URL"]);
    expect(JSON.stringify(r)).not.toContain("hunter2");
  });
  it("gates exact Maven and Gradle versions", () => {
    const pom =
      "<project><properties><v.x>2.0</v.x></properties><dependencies><!-- <dependency><groupId>c</groupId><artifactId>c</artifactId></dependency> --><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v.x}</version><exclusions><exclusion><groupId>e</groupId><artifactId>e</artifactId></exclusion></exclusions></dependency><dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency><dependency><groupId>g</groupId><artifactId>loose</artifactId><version>[1,)</version></dependency></dependencies></project>";
    const r = manifestChange("pom.xml", pom.replace("<v.x>2.0", "<v.x>1.0").replace(/<dependency><groupId>g<\/groupId><artifactId>loose.*?<\/dependency>/, ""), pom, new Map(), []);
    expect(r.packages).toEqual([{ ecosystem: "maven", name: "g:a", version: "2.0", from: "1.0" }]);
    expect(r.held.map((h) => h.what)).toEqual(["pom.xml: g:loose"]);
    const g = manifestChange("app/build.gradle.kts", null, 'dependencies {\n  implementation("g:a:1.0")\n  // implementation("g:off:1.0")\n  api "g:dyn:1.+"\n}\n', new Map(), []);
    expect([g.packages.map((p) => p.name), g.held.map((h) => h.what)]).toEqual([["g:a"], ["app/build.gradle.kts: g:dyn"]]);
    expect(manifestChange("build.gradle", null, 'x "g:a:1.0"', locks({ "gradle.lockfile": [["g:a", "1.0"]] }, "maven"), [])).toEqual({ held: [], packages: [] });
  });
  it("works in levi deps diff, for the working tree and a commit", async () => {
    registries();
    const root = repo({ "package.json": pkg({ a: "1.0.0" }), "package-lock.json": JSON.stringify({ packages: { "node_modules/a": { version: "1.0.0" } } }), "examples/package.json": "{}" });
    git(root, "checkout", "-qb", "work");
    write(root, { "package.json": pkg({ a: "1.0.0", evil: "^1" }), "new/requirements.txt": "loose\n", "examples/package.json": pkg({ x: "1" }) });
    symlinkSync("/etc/hostname", path.join(root, "pyproject.toml"));
    for (const o of [{}, { head: "work" }]) {
      expect(await depsDiff(root, "main", { agent: false, ...o })).toBe(2);
      for (const t of [
        "package.json: evil: declared, but not in package-lock.json",
        "new/requirements.txt: loose: not pinned",
        "pyproject.toml: is a link",
        "not checked, as test data or examples: examples/package.json",
      ])
        expect(io.err() + io.out()).toContain(t);
      if (!("head" in o)) commit(root);
    }
  });
});

describe("who built it", () => {
  const der = Buffer.from(readFileSync(new URL("./fixtures/gitlab-certificate.txt", import.meta.url), "utf8"), "base64");
  const old = "https://slsa.dev/provenance/v0.2";
  const world = () =>
    stubFetch([
      [/-\/npm\/v1\/attestations/, { attestations: [{ predicateType: old, bundle: { dsseEnvelope: { payload: "e30=" } } }] }],
      [/-\/npm\/v1\/keys/, { keys: [] }],
      [/registry\.npmjs/, { repository: { url: "git+https://gitlab.com/html-validate/html-validate.git" }, dist: { integrity: "sha512-YQ==", tarball: "x", attestations: { url: "x" } } }],
    ]);
  const p = { ecosystem: "npm" as const, name: "@o/x", version: "1.0.0" };
  const bundle = (cert: Buffer, name = p.name) =>
    JSON.stringify({
      invalid: [],
      missing: [],
      verified: [{ name, version: "1.0.0", attestationBundles: [{ predicateType: old, bundle: { verificationMaterial: { certificate: { rawBytes: cert.toString("base64") } } } }] }],
    });

  it("reads the project from a real GitLab certificate, and from nothing else", () => {
    expect(gitlabIdentity(der)).toEqual({ repository: "gitlab.com/html-validate/html-validate", workflow: "gitlab.com/html-validate/html-validate//.gitlab-ci.yml" });
    // Another issuer in the certificate: the same project name proves nothing.
    const other = Buffer.from(der);
    const at = other.indexOf(Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 8]));
    other.write("https://gitlab.co_", other.indexOf("https://gitlab.com", at));
    expect(gitlabIdentity(other)).toBeUndefined();
    for (const u of ["https://gitlab.com/g/s/r.git", "git+ssh://git@gitlab.com/g/s/r.git", "git@gitlab.com:g/s/r.git", "gitlab:g/s/r"])
      expect(gitlabRepoOf(u.replace("git+ssh", "ssh")), u).toBe("gitlab.com/g/s/r");
    expect(gitlabRepoOf("https://evil.example/gitlab/x")).toBeUndefined();
  });
  it("lets npm check it, without a login or an install", async () => {
    world();
    programs.set("npm", (_a, o) => {
      expect(JSON.parse(readFileSync(path.join(o.cwd!, "node_modules/@o/x/package.json"), "utf8"))).toEqual({ name: "@o/x", version: "1.0.0" });
      return bundle(der);
    });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "verified", repository: "gitlab.com/html-validate/html-validate", declared: "gitlab.com/html-validate/html-validate" });
    const call = ran.find((r) => r.cmd === "npm")!;
    expect(call.args.slice(0, 2)).toEqual(["audit", "signatures"]);
    expect(call.args.join(" ")).toMatch(/--registry=https:\/\/registry\.npmjs\.org\/ --userconfig=\S+levi-att-/);
  });
  it("tells a bad attestation from one it could not check", async () => {
    const got = async (reply: Parameters<typeof programs.set>[1]) => {
      world();
      programs.set("npm", reply);
      return ((await verifyPackage(p)) as { attestation: string }).attestation;
    };
    expect(await got(() => ({ exitCode: 1, stdout: '{"invalid":[{"name":"@o/x","code":"EATTESTATIONVERIFY"}],"missing":[]}' }))).toBe("failed");
    expect(await got(() => ({ exitCode: 1, stderr: "npm error code EATTESTATIONSUBJECT" }))).toBe("failed");
    expect(await got(() => ({ exitCode: 1, stderr: "npm error network" }))).toBe("unchecked");
    expect(await got(() => '{"invalid":[],"missing":[]}')).toBe("unchecked");
    expect(await got(() => bundle(der, "other"))).toBe("unchecked");
    expect(await got(() => bundle(Buffer.from("junk")))).not.toBe("verified");
    programs.clear();
    world();
    expect(await verifyPackage(p)).toMatchObject({ attestation: "unchecked", detail: "npm is not installed" });
  });

  const digest = `ghcr.io/o/app@sha256:${"a".repeat(64)}`;
  const image = (source?: string, digests = [digest]) => ({ Metadata: { RepoDigests: digests, ImageConfig: { config: { Labels: source ? { "org.opencontainers.image.source": source } : null } } } });
  const good = JSON.stringify([
    { verificationResult: { signature: { certificate: { sourceRepositoryURI: "https://github.com/o/app", buildSignerURI: "https://github.com/o/app/.github/workflows/i.yml@refs/heads/main" } } } },
  ]);
  it("checks an image by digest against the repository it names", async () => {
    programs.set("gh", () => good);
    expect(await imageAttestation(image("https://github.com/o/app"), "ghcr.io/o/app")).toEqual({ findings: [], tools: ["image-attestation:ghcr.io/o/app"] });
    expect(ran.at(-1)!.args.slice(0, 5)).toEqual(["attestation", "verify", `oci://${digest}`, "--repo", "o/app"]);
    programs.set("gh", (a) => (a.includes("--bundle-from-oci") ? good : { exitCode: 1, stderr: "HTTP 404: Not Found" }));
    expect((await verifyImage(digest, "o/app")).attestation).toBe("verified");
    programs.set("gh", (a) => ({ exitCode: 1, stderr: a.includes("--bundle-from-oci") ? "Error: no attestations found in the OCI registry" : "HTTP 404: Not Found" }));
    expect((await verifyImage(digest, "o/app")).attestation).toBe("none");
    programs.set("gh", () => ({ exitCode: 1, stderr: 'Error: verifying with issuer "sigstore.dev"' }));
    expect((await imageAttestation(image("https://github.com/o/app"), "ghcr.io/o/app")).findings[0]).toMatchObject({ severity: "high", ruleId: "image.attestation-invalid" });
    programs.set("gh", () => ({ exitCode: 4, stderr: "gh auth login" }));
    expect(await imageAttestation(image("https://github.com/o/app"), "ghcr.io/o/app")).toEqual({ findings: [], tools: [] });
  });
  it("asks nobody about an image without a digest or a GitHub source", async () => {
    programs.set("gh", () => good);
    for (const i of [image(), image("https://gitlab.com/o/app"), image("https://github.com/o/app", [])]) await imageAttestation(i, "ghcr.io/o/app");
    expect((await verifyImage("ghcr.io/o/app:latest", "o/app")).attestation).toBe("unchecked");
    expect(ran.filter((r) => r.cmd === "gh")).toEqual([]);
  });
});

describe("signed SBOMs", () => {
  it("never vouches for something else, and passes files as arguments", async () => {
    const d = tmp();
    write(d, { k: "key", "s.json": '{"bomFormat":"CycloneDX","components":[]}', "x.json": "{}", signers: "me ssh-ed25519 AAAA\n" });
    await expect(signSbom(d, "x.json", "k")).rejects.toThrow("not a CycloneDX or SPDX");
    await expect(signSbom(d, "s.json", "nope")).rejects.toThrow("no such key");
    programs.set("ssh-keygen", () => ({ exitCode: 255, stderr: "bad passphrase" }));
    write(d, { "s.json.sig": "old" });
    await expect(signSbom(d, "s.json", "k")).rejects.toThrow("bad passphrase");
    expect(readFileSync(path.join(d, "s.json.sig"), "utf8")).toBe("old");
    programs.set("ssh-keygen", (a) => (writeFileSync(`${a.at(-1)}.sig`, "new"), ""));
    expect(await signSbom(d, "s.json", "k")).toBe(0);
    expect(readFileSync(path.join(d, "s.json.sig"), "utf8")).toBe("new");
  });
  it("accepts only a known signer and an unchanged file", async () => {
    const d = tmp();
    write(d, { "s.json": '{"bomFormat":"CycloneDX","components":[]}', "s.json.sig": "s", signers: "me ssh-ed25519 AAAA\n" });
    programs.set("ssh-keygen", (a) => (a[1] === "find-principals" ? { exitCode: 255, stderr: "no principal matched" } : ""));
    expect(await verifySbom(d, "s.json", "signers")).toBe(3);
    programs.set("ssh-keygen", (a) => (a[1] === "find-principals" ? "me\n" : { exitCode: 255 }));
    expect(await verifySbom(d, "s.json", "signers")).toBe(3);
    programs.set("ssh-keygen", (a, o) =>
      a[1] === "find-principals" ? "me\n" : (expect([a[a.indexOf("-n") + 1], o.input]).toEqual(["levi-sbom", '{"bomFormat":"CycloneDX","components":[]}']), "Good"),
    );
    expect(await verifySbom(d, "s.json", "signers")).toBe(0);
    await expect(verifySbom(d, "s.json", "gone")).rejects.toThrow("no such file");
  });
});

describe("tokens and settings of the CI system", () => {
  it("knows registry tokens by their names", () => {
    expect(["NPM_TOKEN", "MY_NPM_TOKEN", "PYPI_API_TOKEN", "CARGO_REGISTRY_TOKEN", "TWINE_PASSWORD"].map((n) => registryOfToken(n)?.name)).toEqual(["npm", "npm", "PyPI", "crates.io", "PyPI"]);
    for (const n of ["GITHUB_TOKEN", "DEPLOY_KEY", "DB_PASSWORD"]) expect(registryOfToken(n), n).toBeUndefined();
  });
  it("finds them in repository, organisation and environment secrets on GitHub", async () => {
    const answers = (o: Record<string, object>) =>
      programs.set("gh", (a) => {
        if (a[0] === "repo") return JSON.stringify({ nameWithOwner: "o/r", url: "https://github.com/o/r", defaultBranchRef: { name: "main" } });
        const k = Object.keys(o).find((x) => a[5]!.includes(x));
        return k ? JSON.stringify(o[k]) : { exitCode: 1, stdout: '{"status":"403"}' };
      });
    const all = {
      "actions/secrets": { secrets: [{ name: "DEPLOY" }] },
      "environments/pro%20d/secrets": { secrets: [{ name: "NPM_TOKEN", updated_at: "2024-05-01T00:00:00Z" }] },
      "environments?": { environments: [{ name: "pro d" }] },
    };
    answers(all);
    const r = await runGithubControls(tmp());
    expect(r.findings).toMatchObject([{ ruleId: "github.publish-tokens", severity: "medium", message: expect.stringContaining("NPM_TOKEN (npm, set 2024-05-01)") }]);
    const { "environments/pro%20d/secrets": _gone, ...part } = all;
    answers(part);
    const u = await runGithubControls(tmp());
    expect([u.findings, u.note]).toEqual([[], expect.stringContaining("publish-tokens")]);
  });

  const n = (...nodes: object[]) => ({ nodes, pageInfo: { hasNextPage: false } });
  const project = (o: object = {}) => ({
    onlyAllowMergeIfPipelineSucceeds: true,
    repository: { rootRef: "main" },
    ciCdSettings: { inboundJobTokenScopeEnabled: true, pushRepositoryForJobTokenAllowed: false },
    branchRules: n({
      name: "main",
      isDefault: true,
      isProtected: true,
      approvalRules: n({ approvalsRequired: 1 }),
      branchProtection: { allowForcePush: false, pushAccessLevels: n({ accessLevel: 0 }) },
    }),
    projectMembers: n({ accessLevel: { integerValue: 50 } }, { accessLevel: { integerValue: 30 } }),
    ciVariables: n(),
    inheritedCiVariables: n(),
    ...o,
  });
  const gitlab = async (p: object | null, url = "https://gitlab.com/g/s/r.git") => {
    const root = repo();
    git(root, "remote", "add", "origin", url);
    programs.set("glab", () => JSON.stringify({ data: { project: p } }));
    return runGitlabControls(root);
  };
  const ids = (r: { findings: Array<{ ruleId: string }> }) => r.findings.map((f) => f.ruleId.replace("gitlab.", ""));

  it("is content with a well set up GitLab project, and never asks for values", async () => {
    const r = await gitlab(project());
    expect([r.findings, r.note, r.tools.length]).toEqual([[], undefined, 8]);
    expect(QUERY).not.toMatch(/\bvalue\b|mutation|username|email/i);
    const call = ran.find((x) => x.cmd === "glab")!;
    expect(call.args.slice(0, 4)).toEqual(["api", "graphql", "--hostname", "gitlab.com"]);
    expect(call.args.at(-1)).toBe("path=g/s/r");
    expect(call.opts.keepEnv).toEqual(["GITLAB_TOKEN"]);
  });
  it("reports what is open", async () => {
    const r = await gitlab(
      project({
        onlyAllowMergeIfPipelineSucceeds: false,
        ciCdSettings: { inboundJobTokenScopeEnabled: false, pushRepositoryForJobTokenAllowed: true },
        branchRules: n({
          isDefault: true,
          isProtected: true,
          approvalRules: n(),
          branchProtection: { allowForcePush: true, pushAccessLevels: n({ accessLevel: 40 }, { accessLevel: 40, deployKey: { id: "1" } }) },
        }),
        projectMembers: n(...Array.from({ length: 6 }, () => ({ accessLevel: { integerValue: 40 } }))),
        ciVariables: n({ key: "NPM_TOKEN", protected: false, masked: true }, { key: "COLOR", protected: false, masked: false }),
      }),
    );
    expect(ids(r)).toEqual(["protected-branch", "direct-push", "required-reviews", "required-checks", "maintainers", "job-token", "publish-tokens", "variable-exposure"]);
    expect(r.findings.at(-1)!.message).toContain("NPM_TOKEN (not protected)");
    expect(ids(await gitlab(project({ branchRules: n() })))).toEqual(["protected-branch", "required-reviews"]);
  });
  it("does not take an outsider's empty answer for an open project", async () => {
    // As gitlab.com answers someone who is not a member, also for a protected branch.
    const r = await gitlab(project({ ciCdSettings: null, branchRules: n(), ciVariables: null, inheritedCiVariables: null }));
    expect(r.findings).toEqual([]);
    expect(r.tools).toEqual(["gitlab/required-checks"]);
    expect(r.note).toContain("protected-branch, direct-push, required-reviews, maintainers, job-token, publish-tokens, variable-exposure");
    // GitLab Free has no approval rules: not known, instead of "no review".
    expect((await gitlab(project({ branchRules: n({ isDefault: true, isProtected: true, approvalRules: null, branchProtection: { allowForcePush: false, pushAccessLevels: n() } }) }))).note).toContain(
      "required-reviews",
    );
    expect((await gitlab(null)).note).toContain("cannot read g/s/r");
  });
  it("keeps the token at gitlab.com", async () => {
    await gitlab(project(), "git@git.corp.example:g/r.git");
    const call = ran.find((x) => x.cmd === "glab")!;
    expect([call.args[3], call.opts.keepEnv]).toEqual(["git.corp.example", undefined]);
    ran.length = 0;
    expect((await gitlab(project(), "https://github.com/o/r.git")).note).toContain("not a GitLab project");
    expect(ran.some((x) => x.cmd === "glab")).toBe(false);
    expect(gitlabRemote("ssh://git@gitlab.com:22/g/r.git")).toEqual({ host: "gitlab.com", path: "g/r" });
    expect(gitlabRemote("/srv/git/x")).toBeNull();
  });
});

describe("package-manager settings in the home directory", () => {
  it("names problems and never values", async () => {
    const home = tmp();
    write(home, {
      ".npmrc": "//registry.npmjs.org/:_authToken=npm_hunter2\nstrict-ssl=false\n",
      ".config/pip/pip.conf": "[global]\nextra-index-url = https://u:hunter2@corp.example/simple\n",
      ".pypirc": "[pypi]\npassword = pypi-hunter2\n",
      ".yarnrc.yml": "enableScripts: true\nnpmAuthToken: hunter2\n",
      ".cargo/credentials.toml": '[registry]\ntoken = "hunter2"\n',
      ".config/uv/uv.toml": 'index-strategy = "unsafe-best-match"\n',
    });
    const r = await homePackageSettings(home, {});
    expect(JSON.stringify(r)).not.toContain("hunter2");
    expect(new Set(r.filter((x) => !x.ok).map((x) => x.file))).toEqual(
      new Set(["~/.npmrc", "~/.config/pip/pip.conf", "~/.pypirc", "~/.yarnrc.yml", "~/.cargo/credentials.toml", "~/.config/uv/uv.toml"]),
    );
  });
  it("is content with safe ones", async () => {
    const home = tmp();
    write(home, { ".npmrc": "min-release-age=7\nignore-scripts=true\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", ".config/uv/uv.toml": 'exclude-newer = "7 days"\n' });
    programs.set("uv", () => "");
    const r = await homePackageSettings(home, {});
    expect(r).toHaveLength(3);
    expect(r.every((x) => x.ok)).toBe(true);
    expect(await homePackageSettings(tmp(), {}).then((x) => x.filter((y) => y.file.includes("npmrc")))).toEqual([]);
  });
  it("reads the waiting period of pnpm, bun and uv where each keeps it", async () => {
    for (const p of ["pnpm", "bun", "uv"]) programs.set(p, () => "");
    const at = async (files: Record<string, string>) => {
      const home = tmp();
      write(home, files);
      return Object.fromEntries((await homePackageSettings(home, {})).filter((n) => /waiting period|waits/.test(n.text) && !n.file.includes("npmrc")).map((n) => [n.file, n.ok]));
    };
    const [Y, RC, BUN, UV] = ["~/.config/pnpm/config.yaml", "~/.config/pnpm/rc", "~/.bunfig.toml", "~/.config/uv/uv.toml"];
    expect(await at({})).toEqual({ [Y]: false, [BUN]: false, [UV]: false });
    expect(await at({ ".config/pnpm/config.yaml": "minimumReleaseAge: 10080\n", ".bunfig.toml": "[install]\nminimumReleaseAge = 604800\n" })).toEqual({ [Y]: true, [BUN]: true, [UV]: false });
    expect(await at({ ".config/pnpm/rc": "minimum-release-age=10080\n", ".config/uv/uv.toml": "exclude-newer = false\n" })).toEqual({ [RC]: true, [BUN]: false, [UV]: false });
    expect(await at({ ".npmrc": "minimum-release-age=10080\n" })).toMatchObject({ [Y]: true });
    // Zero is no waiting period, and a file that is not YAML says nothing.
    expect(await at({ ".config/pnpm/config.yaml": "minimumReleaseAge: 0\n", ".bunfig.toml": "minimumReleaseAge = 0\n" })).toEqual({ [Y]: false, [BUN]: false, [UV]: false });
    expect(await at({ ".config/pnpm/config.yaml": "a: [\n" })).toMatchObject({ [Y]: false });
  });
  it("looks where the environment points", async () => {
    const [home, config] = [tmp(), tmp()];
    write(config, { "pip/pip.conf": "[global]\ntrusted-host = corp.example\n", npmrc: "strict-ssl=false\n" });
    write(home, { ".yarnrc.yml": "enableStrictSsl: false\n", ".config/pip/pip.conf": "[global]\ntrusted-host = not.read\n" });
    const r = await homePackageSettings(home, { XDG_CONFIG_HOME: config, NPM_CONFIG_USERCONFIG: path.join(config, "npmrc") });
    expect(r.filter((n) => /trusted-host|strict-ssl|enableStrictSsl/.test(n.text)).map((n) => n.file)).toEqual([path.join(config, "npmrc"), "~/.yarnrc.yml", path.join(config, "pip/pip.conf")]);
    expect(await homePackageSettings(home, { XDG_CONFIG_HOME: "relative" }).then((x) => x.some((n) => n.file === "~/.config/pip/pip.conf"))).toBe(true);
  });
  it("does not take a reference or an empty value for a stored login", async () => {
    const stored = async (files: Record<string, string>) => {
      const home = tmp();
      write(home, files);
      return (await homePackageSettings(home, {})).filter((n) => n.text.includes("plain text")).length;
    };
    for (const v of ["${T}", '"${T}"', "'${T-}'", '""', "\nenableScripts: false"]) expect([v, await stored({ ".yarnrc.yml": `npmAuthToken: ${v}\n` })]).toEqual([v, 0]);
    for (const v of ["x1", '"x1"', "'x1'"]) expect([v, await stored({ ".yarnrc.yml": `npmAuthToken: ${v}\n` })]).toEqual([v, 1]);
    expect(await stored({ ".pypirc": "[pypi]\npassword =\nusername = __token__\n", ".cargo/credentials.toml": "token =\n[other]\n" })).toBe(0);
    expect(await stored({ ".gem/credentials": "---\n:rubygems_api_key: rubygems_x\n" })).toBe(1);
  });
});

describe("is the vulnerable code used?", () => {
  it("takes the call graph of osv-scanner for Go", () => {
    const g = (called: Array<boolean | undefined>) =>
      parseOsvScannerJson(
        {
          results: [
            {
              packages: [
                {
                  package: { name: "m", version: "1", ecosystem: "Go" },
                  vulnerabilities: [{ id: "GO-1" }],
                  groups: [{ ids: ["GO-1"], experimental_analysis: Object.fromEntries(called.map((c, i) => [`GO-${i}`, { called: c }])) }],
                },
              ],
            },
          ],
        } as never,
        "/",
      )[0]!.usage;
    expect(g([false, true])).toEqual({ status: "called" });
    expect(g([false])).toEqual({ status: "not-called" });
    expect(g([undefined])).toBeUndefined();
    expect(g([])).toBeUndefined();
  });
  it("finds imports of npm packages, and stays silent about transitive ones", () => {
    const root = repo({
      "package.json": '{"dependencies":{"used":"1","unused":"1","@s/p":"1"}}',
      "src/a.ts": 'import x from "./x";\nimport {\n  y,\n} from "used/sub";\nconst z = await import("@s/p");\n',
      "src/b.js": '// nothing\nrequire("only-here")\n',
    });
    const f = (packageName: string, eco = "npm") => finding({ category: "vulnerable-dependency", packageName, message: `GHSA-x (${eco})` });
    const fs = [f("used"), f("unused"), f("@s/p"), f("transitive"), f("used", "PyPI")];
    markUsage(root, fs);
    expect(fs.map((x) => x.usage)).toEqual([{ status: "imported", at: "src/a.ts:4" }, { status: "not-imported" }, { status: "imported", at: "src/a.ts:5" }, undefined, undefined]);
    const md = ledgerReport({ version: 1, updatedAt: "", findings: [fs[0]!, finding({ usage: { status: "not-called" } })] }, "t");
    expect(md).toContain("_(imported at src/a.ts:4)_");
    expect(md).toContain("nothing calls today: **1**");
  });
});
