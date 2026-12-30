import { beforeEach, describe, expect, it, vi } from "vitest";
import { analyzeCi } from "../src/detect/cicd.js";
import { Config } from "../src/config/schema.js";
import { findingCves } from "../src/knowledge/kev.js";
import { ledgerReport } from "../src/report/markdown.js";
import { freshness, progress, progressSection, timeToFix } from "../src/report/progress.js";
import { runGithubControls } from "../src/scanners/github.js";
import { imageName, isImageRef, parseTrivyImage, runTrivyImage } from "../src/scanners/image.js";
import { compareReleases, ownPackages, repoId, runReleases } from "../src/scanners/releases.js";
import { scanRepo } from "../src/scanners/run.js";
import { mergeScan } from "../src/triage/ledger.js";
import { writeFileSync } from "node:fs";
import { finding, git, isolate, programs, ran, repo, stubFetch, tmp } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
beforeEach(() => {
  programs.clear();
  ran.length = 0;
});

describe("publishing with a stored token", () => {
  const WF = ".github/workflows/release.yml";
  const hits = (text: string, file = WF) => analyzeCi(repo({ [file]: text })).findings.filter((f) => f.ruleId === "ci.publish.long-lived-token");
  const step = (run: string, env = "") => `on: push\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ${run}\n${env}`;
  it("finds the token of each registry", () => {
    expect(hits(step("npm publish", "        env:\n          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n"))[0]).toMatchObject({ line: 8, title: "Publishes to npm with a stored token" });
    expect(hits(step("cargo publish", "        env: { CARGO_REGISTRY_TOKEN: '${{ secrets.CARGO_REGISTRY_TOKEN }}' }\n"))).toHaveLength(1);
    expect(hits("steps:\n  - uses: pypa/gh-action-pypi-publish@v1\n    with:\n      password: ${{ secrets.WHATEVER }}\n")).toHaveLength(1);
    expect(hits("publish:\n  script:\n    - npm config set //registry.npmjs.org/:_authToken $NPM_TOKEN\n    - npm publish\n", ".gitlab-ci.yml")).toHaveLength(1);
  });
  it("is quiet about trusted publishing, other registries and other secrets", () => {
    expect(hits(step("npm publish"))).toEqual([]);
    expect(hits(step("npm publish", "        env:\n          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"))).toEqual([]);
    expect(hits(step("npm publish --registry https://npm.pkg.github.com", "        env:\n          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n"))).toEqual([]);
    expect(hits(step("cargo publish", "        env:\n          CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}\n"))).toEqual([]);
    expect(hits("steps:\n  - uses: docker/login-action@v3\n    with:\n      password: ${{ secrets.DOCKER }}\n  - uses: pypa/gh-action-pypi-publish@v1\n")).toEqual([]);
    expect(hits(step("npm ci", "        env:\n          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n"))).toEqual([]);
    expect(hits(step("npm publish", "        # NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n"))).toEqual([]);
  });
  it("names tools for what levi does not do", () => {
    const advice = (text: string) =>
      analyzeCi(repo({ [WF]: text }))
        .advice.map((a) => a.text)
        .join("\n");
    const bare = advice("on: push\njobs:\n  a:\n    runs-on: [self-hosted]\n    steps:\n      - run: docker build .\n");
    for (const t of ["harden-runner", "--ephemeral", "attest-build-provenance", "Dependabot", "schedule"]) expect(bare).toContain(t);
    expect(advice("on:\n  schedule:\n    - cron: '0 1 * * *'\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: step-security/harden-runner@v2\n")).not.toMatch(
      /harden-runner|ephemeral|schedule/,
    );
    expect(analyzeCi(repo()).advice).toEqual([]);
  });
});

describe("GitHub controls", () => {
  type Answer = object | number;
  function github(o: Record<string, Answer>, view: object = {}) {
    programs.set("gh", (a) => {
      if (a[0] === "repo") return JSON.stringify({ nameWithOwner: "o/r", url: "https://github.com/o/r", defaultBranchRef: { name: "main" }, ...view });
      expect(a.slice(0, 5)).toEqual(["api", "--method", "GET", "--hostname", "github.com"]);
      const key = Object.keys(o).find((k) => a[5]!.includes(k));
      const v = key ? o[key]! : 403;
      return typeof v === "number"
        ? { exitCode: 1, stdout: JSON.stringify({ message: v === 404 ? "Branch not protected" : "no", status: String(v) }), stderr: `gh: no (HTTP ${v})` }
        : JSON.stringify(v);
    });
    return runGithubControls(tmp());
  }
  const admin = (n: number) => Array.from({ length: n }, () => ({ login: "someone-private", permissions: { admin: true, push: true } }));
  it("reports what is open, without account names", async () => {
    const r = await github({
      "actions/secrets": { secrets: [] },
      "/environments": { environments: [] },
      "/rules/": [],
      "/protection": 404,
      "branches/main": { protected: false },
      "collaborators?per": admin(7),
      outside: admin(1),
      "/keys": [{ read_only: false }],
      workflow: { default_workflow_permissions: "write", can_approve_pull_request_reviews: true },
    });
    expect(r.findings.map((f) => f.ruleId)).toEqual(["github.required-reviews", "github.required-checks", "github.outside-access", "github.admins", "github.deploy-keys", "github.workflow-token"]);
    expect(r.note).toBeUndefined();
    expect(JSON.stringify(r)).not.toContain("someone-private");
  });
  it("accepts rulesets as well as classic protection", async () => {
    const ok = { "collaborators?per": admin(2), outside: [], "/keys": [], workflow: { default_workflow_permissions: "read" } };
    expect((await github({ ...ok, "/rules/": [{ type: "pull_request", parameters: { required_approving_review_count: 1 } }, { type: "required_status_checks" }] })).findings).toEqual([]);
    expect((await github({ ...ok, "/rules/": [], "/protection": { required_pull_request_reviews: { required_approving_review_count: 2 }, required_status_checks: {} } })).findings).toEqual([]);
    expect((await github({ ...ok, "/rules/": [{ type: "pull_request", parameters: { required_approving_review_count: 0 } }], "/protection": 404 })).findings[0]?.ruleId).toBe(
      "github.required-reviews",
    );
  });
  it("does not call an unreadable setting fine, or missing", async () => {
    const r = await github({ "/rules/": [], "/protection": 403, "branches/main": { protected: true } });
    expect(r).toMatchObject({ findings: [], tools: [] });
    expect(r.note).toContain("required-reviews, required-checks, outside-access, admins, deploy-keys, workflow-token, publish-tokens");
  });
  it("does not ask one person to review themselves, and stays on github.com", async () => {
    expect((await github({ "/rules/": [], "/protection": 404, "collaborators?per": admin(1) })).findings[0]).toMatchObject({ severity: "info" });
    expect((await github({}, { url: "https://ghe.example/o/r" })).note).toContain("only for repositories on github.com");
  });
});

describe("releases you did not make", () => {
  const files = {
    "package.json": '{"name":"@o/lib","version":"1.0.0"}',
    "tool/package.json": '{"name":"hidden","version":"1.0.0","private":true}',
    "py/pyproject.toml": '[project]\nname = "pylib"\n',
    "c/Cargo.toml": '[package]\nname = "c"\npublish = false\n',
    "test/fixtures/package.json": '{"name":"fixture","version":"1"}',
  };
  const DAY = 86_400_000;
  const rel = (vs: string[], prov: boolean[] = []) => vs.map((version, i) => ({ version, at: i * DAY, provenance: prov[i] ?? false }));
  const p = { eco: "npm" as const, name: "@o/lib" };

  it("takes only packages that are published", () => {
    expect(
      ownPackages(repo(files))
        .map((x) => x.name)
        .sort(),
    ).toEqual(["@o/lib", "pylib"]);
    expect(ownPackages(repo({ "package.json": '{"name":"../../x?y","version":"1"}' }))).toEqual([]);
  });
  it("compares with the tags, from the first tagged release on", () => {
    const tags = new Set(["@o/lib@1.1.0", "v1.2.0", "lib-v1.3.0"]);
    expect(compareReleases(p, rel(["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.3.1"]), tags).untagged.map((r) => r.version)).toEqual(["1.3.1"]);
    expect(compareReleases(p, rel(["1.0.0", "1.1.0"]), new Set())).toMatchObject({ untagged: [], note: expect.stringContaining("no tag") });
    expect(compareReleases(p, rel(["1.0.0", "1.0.1", "1.0.2"], [true, true, false]), new Set(["1.0.0", "1.0.1", "1.0.2"])).lostProvenance.map((r) => r.version)).toEqual(["1.0.2"]);
  });
  it("normalises repository addresses", () => {
    for (const u of ["git+https://github.com/O/R.git", "git@github.com:o/r.git", "ssh://git@github.com/o/r", "github:o/r", "https://x:y@github.com/o/r"]) expect(repoId(u), u).toBe("github.com/o/r");
    expect(repoId("/srv/git/x")).toBeUndefined();
  });
  it("reads the registry and the remote's tags", async () => {
    const root = repo({ "package.json": files["package.json"] });
    git(root, "remote", "add", "origin", "https://github.com/o/r.git");
    programs.set("git", (a) => (a[0] === "remote" ? "https://github.com/o/r.git\n" : a[0] === "ls-remote" ? "x\trefs/tags/v1.0.0\ny\trefs/tags/v1.1.0\n" : ""));
    const doc = (url: string) => ({ time: { "1.0.0": "2026-01-01", "1.1.0": "2026-02-01", "1.1.1": "2026-03-01" }, versions: { "1.0.0": { repository: { url } }, "1.1.0": {}, "1.1.1": {} } });
    stubFetch([[/npmjs/, doc("git+https://github.com/o/r.git")]]);
    // visibleFiles uses git itself, so the scripted git must not hide the manifest.
    const r = await runReleases(root);
    expect(r.findings.map((f) => f.title)).toEqual(["@o/lib 1.1.1 was published without a tag here"]);
    expect(r.findings[0]).toMatchObject({ severity: "medium" });
    expect(r.tools).toEqual(["levi-releases/npm:@o/lib"]);
    const built = doc("git+https://github.com/o/r.git");
    (built.versions["1.1.1"] as object as { dist: object }).dist = { attestations: {} };
    stubFetch([[/npmjs/, built]]);
    expect((await runReleases(root)).findings[0]).toMatchObject({ severity: "low", message: expect.stringContaining("only the tag failed") });
    stubFetch([[/npmjs/, doc("https://github.com/someone/else")]]);
    expect(await runReleases(root)).toMatchObject({ findings: [], tools: [], note: expect.stringContaining("does not point to this repository") });
    stubFetch([[/npmjs/, 500]]);
    expect(await runReleases(root)).toMatchObject({ findings: [], tools: [], note: expect.stringContaining("registry not read") });
    programs.set("git", (a) => (a[0] === "remote" ? "https://github.com/o/r.git\n" : { exitCode: 128 }));
    expect((await runReleases(root)).note).toContain("could not read the tags");
  });
});

describe("built images", () => {
  const vuln = (PkgName: string, id: string, Severity: string, FixedVersion?: string) => ({ VulnerabilityID: id, PkgName, InstalledVersion: "1", FixedVersion, Severity });
  const json = {
    Results: [
      {
        Target: "app (debian 12)",
        Type: "debian",
        Vulnerabilities: [vuln("libc", "CVE-2024-1111", "LOW", "2"), vuln("libc", "CVE-2024-2222", "CRITICAL", "3"), vuln("zlib", "CVE-2024-3333", "HIGH")],
      },
      { Target: "/app/.env", Secrets: [{ RuleID: "aws", Title: "AWS key", Severity: "CRITICAL", Match: "AKIA-PLANTED" }] },
    ],
  };
  it("gives one finding per package and never the secret", () => {
    const r = parseTrivyImage(json, "app");
    expect(r.unfixed).toBe(1);
    expect(r.findings.map((f) => `${f.severity} ${f.title}`)).toEqual(["critical libc 1 in image app: CVE-2024-2222 and 1 more", "critical Secret in image app: AWS key"]);
    expect(JSON.stringify(r)).not.toContain("PLANTED");
    expect(findingCves(r.findings[0]!).sort()).toEqual(["CVE-2024-1111", "CVE-2024-2222"]);
  });
  it("names an image without its tag", () => {
    for (const [ref, name] of [
      ["app", "app"],
      ["app:1.2", "app"],
      ["reg.io:5000/a/app:1@sha256:ab", "reg.io:5000/a/app"],
      ["reg.io:5000/app", "reg.io:5000/app"],
    ] as const)
      expect(imageName(ref)).toBe(name);
    for (const bad of ["--config=x", "", "a b", "$(x)"]) expect(isImageRef(bad), bad).toBe(false);
  });
  it("closes findings of the same image only, and none after a failed scan", async () => {
    const root = repo();
    let reply: object | null = json;
    programs.set("trivy", (a) => {
      if (!reply) return { exitCode: 1, stderr: "FATAL no such image" };
      writeFileSync(a[a.indexOf("--output") + 1]!, JSON.stringify(reply));
      return "";
    });
    const cfg = Config.parse({ scanners: { sast: "off", secrets: false, sca: false, trivy: false, ci: false, eol: false, kev: false, agentTooling: false, appChecks: false, modelFiles: false } });
    const ledger = { version: 1 as const, updatedAt: "", findings: [] };
    const scan = async (image: string) => {
      const o = await scanRepo(root, cfg, tmp(), { images: [image] });
      return { o, m: await mergeScan(ledger, o.findings, { cfg, project: null, suppressions: { version: 1, suppressions: [] }, root, completeTools: o.completeTools }) };
    };
    expect((await scan("app:1")).m.new).toBe(2);
    reply = null;
    const failed = await scan("app:2");
    expect(failed.m.fixed).toBe(0);
    expect(failed.o.skipped[0]!.reason).toContain("FATAL no such image");
    reply = { Results: [] };
    expect((await scan("other:1")).m.fixed).toBe(0);
    expect((await scan("app:3")).m.fixed).toBe(2);
    expect(ledgerReport(ledger as never, "t")).toContain("Time to fix");
    expect((await runTrivyImage(root, "missing.tar", tmp(), 0)).note).toContain("no such file");
    expect((await runTrivyImage(root, "--config=x", tmp(), 0)).note).toContain("not an image name");
  });
});

describe("progress", () => {
  const at = (d: number) => new Date(Date.parse("2026-01-01") + d * 86_400_000).toISOString();
  it("measures time to fix, older ledgers included", () => {
    const l = {
      version: 1 as const,
      updatedAt: "",
      findings: [
        finding({ status: "fixed", severity: "high", firstSeen: at(0), lastSeen: at(2), dueAt: at(2).slice(0, 10) }),
        finding({ status: "fixed", severity: "low", firstSeen: at(0), lastSeen: at(99), fixedAt: at(10), dueAt: at(5).slice(0, 10) }),
        finding({ status: "open", firstSeen: at(200) }),
      ],
    };
    expect(timeToFix(l, Date.parse(at(210)))).toMatchObject({ fixed: 2, medianDays: 6, recentFixed: 0, recentFound: 1, onTime: 1, withDue: 2 });
    expect(timeToFix({ ...l, findings: [] })).toBeNull();
  });
  it("counts how far direct dependencies are behind", async () => {
    const root = repo({
      "package.json": JSON.stringify({ dependencies: { a: "^1", b: "^1", c: "^1", priv: "^1", here: "file:./x" }, devDependencies: { d: "^1" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(["a", "b", "c", "d", "priv"].map((n) => [`node_modules/${n}`, { version: "1.0.0" }])) }),
    });
    stubFetch([
      [/\/a\/latest/, { version: "1.0.0" }],
      [/\/b\/latest/, { version: "1.2.0" }],
      [/\/c\/latest/, { version: "3.0.0" }],
      [/\/d\/latest/, { version: "1.0.4" }],
      [/priv/, 404],
    ]);
    expect(await freshness(root)).toEqual({ total: 5, current: 1, patch: 1, minor: 1, major: 1, unknown: ["priv"] });
    const text = progressSection(await progress(root, { version: 1, updatedAt: "", findings: [] })).join("\n");
    expect(text).toContain("**1 of 4** direct dependencies (25%)");
    expect(text).toContain("no SBOM yet");
  });
});
