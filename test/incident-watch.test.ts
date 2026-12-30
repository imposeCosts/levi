import { rmSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { incident, reachableSecrets } from "../src/commands/incident.js";
import { watch } from "../src/commands/watch.js";
import { type Advisory, affects, isMalware } from "../src/deps/osv.js";
import { capture, commit, isolate, programs, repo, stubFetch, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
process.env.XDG_CACHE_HOME = path.join(isolate(), ".cache");

const lock = (o: Record<string, string>) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: Object.fromEntries([["", {}], ...Object.entries(o).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://registry.npmjs.org/${n}/-/x.tgz`, integrity: "sha512-x" }])]),
  });
const MAL = { id: "MAL-2026-7", summary: "worm in left-otter", affected: [{ package: { name: "left-otter", ecosystem: "npm" }, versions: ["1.2.1"] }] };
const VULN = {
  id: "GHSA-2222-3333-4444",
  summary: "bad regex",
  details: "",
  database_specific: { cwe_ids: ["CWE-1333"] },
  affected: [{ package: { name: "left-otter", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.2" }] }] }],
};

let io: ReturnType<typeof capture>;
let root: string;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  root = repo({ "package.json": '{"dependencies":{"left-otter":"1"}}', "package-lock.json": lock({ "left-otter": "1.2.0" }) });
});
const set = (v: Record<string, string>) => (write(root, { "package-lock.json": lock(v) }), commit(root));

describe("levi incident", () => {
  it("finds a package that is gone again, says when, and what it could read", async () => {
    stubFetch([[/vulns\/MAL-2026-7/, MAL]]);
    write(root, {
      ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: npm ci\n        env:\n          T: ${{ secrets.NPM_TOKEN }}\n          # ${{ secrets.OLD }}\n",
      ".github/workflows/x.yml": "steps:\n  - run: echo ${{ secrets.OTHER }}\n",
    });
    const bad = set({ "left-otter": "1.2.1" });
    const good = set({ "left-otter": "1.2.2" });
    expect(await incident(root, "mal-2026-7")).toBe(2);
    expect(io.err()).toContain("(malware)");
    expect(io.err()).toMatch(new RegExp(`was here {2}npm:left-otter@1\\.2\\.1.*since .*${bad.slice(0, 10)}.* until .*${good.slice(0, 10)}`));
    expect(io.err()).toMatch(/Replace these CI secrets.*ci\.yml.*: NPM_TOKEN\n/);
    expect(io.err()).not.toMatch(/OTHER|OLD/);
  });

  it("names the version from before, and looks in a lockfile that was deleted", async () => {
    stubFetch([[/vulns\/MAL-2026-7/, MAL]]);
    write(root, { "package-lock.json": lock({ "left-otter": "1.2.1" }) });
    expect(await incident(root, "left-otter@1.2.1", { json: true })).toBe(2);
    expect(JSON.parse(io.out()).places).toMatchObject([{ now: true, version: "1.2.1" }]); // not committed
    commit(root);
    await incident(root, "MAL-2026-7");
    expect(io.err()).toMatch(/here now[\s\S]*Go back to 1\.2\.0/);
    rmSync(path.join(root, "package-lock.json"));
    commit(root);
    expect(await incident(root, "MAL-2026-7")).toBe(2);
    expect(io.err()).toContain("was here  npm:left-otter@1.2.1");
  });

  it("a vulnerability that is no malware asks for an update, not for new keys", async () => {
    stubFetch([[/vulns\/GHSA/, VULN]]);
    expect(await incident(root, "GHSA-2222-3333-4444")).toBe(2);
    expect(io.err()).toMatch(/fix: 1\.2\.2/);
    expect(io.err()).not.toMatch(/secrets|Disconnect/);
  });

  it("does not say 'not here' when it cannot know", async () => {
    expect(await incident(root, "nothing-like-it")).toBe(0);
    write(root, { "sub/bun.lockb": "\0" });
    expect(await incident(root, "nothing-like-it")).toBe(1);
    stubFetch([]);
    await expect(incident(root, "MAL-2026-9")).rejects.toThrow("offline");
    await expect(incident(root, "--upload-pack=x")).resolves.toBe(1);
  });

  it("sees secrets that are passed on as a whole", () => {
    write(root, { ".github/workflows/a.yml": "steps:\n - run: pnpm install\n   env:\n     A: ${{ toJSON(secrets) }}\n" });
    expect(reachableSecrets(root)).toEqual([{ file: ".github/workflows/a.yml", names: ["(all of them)"] }]);
  });
});

describe("which versions an advisory is about", () => {
  const p = (version: string, name = "left-otter") => ({ type: "npm", name, version });
  const adv = (affected: unknown) => ({ id: "GHSA-x", summary: "", details: "", aliases: [], affected }) as unknown as Advisory;
  it("reads lists, ranges and whole packages, and says when it cannot compare", () => {
    const pkg = { name: "left-otter", ecosystem: "npm" };
    const range = (events: unknown[]) => adv([{ package: pkg, versions: [], ranges: [{ type: "SEMVER", events }] }]);
    expect(affects(adv([{ package: pkg, versions: ["1.0.0"], ranges: [] }]), p("1.0.1"))).toBe(false);
    expect(affects(adv([{ package: pkg, versions: [], ranges: [] }]), p("9.9.9"))).toBe(true);
    const two = range([{ introduced: "1.0.0" }, { fixed: "1.1.0" }, { introduced: "2.0.0" }, { last_affected: "2.0.5" }]);
    expect(["0.9.0", "1.0.5", "1.1.0", "2.0.5", "2.0.6"].map((v) => affects(two, p(v)))).toEqual([false, true, false, true, false]);
    expect(affects(two, p("1.0.5", "other"))).toBe(false);
    expect(affects(two, p("not-a-version"))).toBeNull();
    expect(isMalware({ ...adv([]), database_specific: { cwe_ids: ["CWE-506"] } })).toBe(true);
  });
});

describe("levi watch", () => {
  const osv = (ids: string[], more: Parameters<typeof stubFetch>[0] = []) =>
    stubFetch([[/querybatch/, (_u: string, i: RequestInit) => ({ results: JSON.parse(String(i.body)).queries.map(() => ({ vulns: ids.map((id) => ({ id })) })) })], ...more]);

  it("passes when nothing is reported, and sends names and versions only", async () => {
    let sent = "";
    stubFetch([[/querybatch/, (_u: string, i: RequestInit) => ((sent = String(i.body)), { results: [{}] })]]);
    expect(await watch(root)).toBe(0);
    expect(JSON.parse(sent)).toEqual({ queries: [{ package: { name: "left-otter", ecosystem: "npm" }, version: "1.2.0" }] });
  });

  it("fails on malware, also when only GitHub's advisory says so, and asks about later pages", async () => {
    osv(["MAL-2026-7"]);
    expect(await watch(root, { json: true })).toBe(3);
    expect(JSON.parse(io.out()).malware).toMatchObject([{ package: "left-otter", file: "package-lock.json", ids: ["MAL-2026-7"] }]);
    osv(["GHSA-2222-3333-4444"], [[/vulns\//, VULN]]);
    expect(await watch(root)).toBe(0);
    osv(["GHSA-5555-3333-4444"], [[/vulns\//, { ...VULN, id: "GHSA-5555-3333-4444", database_specific: { cwe_ids: ["CWE-506"] } }]]);
    expect(await watch(root)).toBe(3);
    let n = 0;
    stubFetch([[/querybatch/, () => ({ results: [n++ ? { vulns: [{ id: "MAL-2026-8" }] } : { vulns: [], next_page_token: "t" }] })]]);
    expect(await watch(root)).toBe(3);
  });

  it("does not pass when it could not check", async () => {
    stubFetch([]);
    expect(await watch(root)).toBe(1);
    stubFetch([[/querybatch/, { results: [] }]]);
    expect(await watch(root)).toBe(1);
    osv(["GHSA-6666-3333-4444"]); // the advisory itself cannot be read
    expect(await watch(root)).toBe(1);
    expect(await watch(repo())).toBe(1);
    osv([]);
    write(root, { "sub/Cargo.toml": '[package]\nname="x"\n[dependencies]\nserde="1"\n' });
    expect(await watch(root)).toBe(0); // said, but no reason to fail every day
    expect(io.err()).toContain("no lockfile");
    write(root, { "bun.lockb": "\0" });
    expect(await watch(root)).toBe(1);
  });
});
