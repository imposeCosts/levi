import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { findingsStore, settleFindings } from "../src/config/findings-store.js";
import { writeContextPack } from "../src/context/pack.js";
import type { ProjectState } from "../src/config/state.js";
import { answers, asked, capture, commit, finding, git, isolate, levi, repo, saveFindings, tmp } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;
const has = (f: string) => existsSync(path.join(root, ".levi", f));
const visible = () => git(root, "ls-files", "-co", "--exclude-standard");

/** As an earlier version left it: ledger and reports in the shared place, committed. */
function earlier(config = {}) {
  state = levi(root, config);
  mkdirSync(state.p("reports"), { recursive: true });
  writeFileSync(state.p("findings.json"), JSON.stringify({ version: 1, updatedAt: "2026-01-01T00:00:00.000Z", findings: [finding()] }));
  writeFileSync(state.p("reports/scan-1.md"), "old");
  commit(root, "levi");
}

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  answers.length = asked.length = 0;
  root = repo();
});

describe("where findings are kept", () => {
  it("keeps them out of git in a new project, whatever the repository's .gitignore says", () => {
    state = levi(root);
    writeFileSync(state.p(".gitignore"), "!private/\n!private/**\n");
    saveFindings(state, [finding()]);
    state.writeReport("scan-1.md", "x");
    expect([has("private/findings.json"), has("private/reports/scan-1.md"), has("findings.json"), has("reports")]).toEqual([true, true, false, false]);
    expect(visible()).not.toContain("private");
    // Also when the repository brings its own file there.
    writeFileSync(state.p("private/.gitignore"), "!*\n");
    state.ensure();
    expect(visible()).not.toContain("private");
  });

  it("refuses a private folder or ledger that is a link", () => {
    state = levi(root, { findings: { store: "repo" } });
    const out = tmp();
    symlinkSync(path.join(out, "ledger"), state.p("findings.json"));
    expect(() => saveFindings(state, [finding()])).toThrow(/symlink/);
    root = repo({ "a.js": "1" });
    mkdirSync(path.join(root, ".levi"));
    symlinkSync(out, path.join(root, ".levi/private"));
    expect(() => levi(root)).toThrow(/symlink/);
    expect(existsSync(path.join(out, "ledger"))).toBe(false);
  });

  it("shares them on request, and leaves counts out of the committed context otherwise", async () => {
    state = levi(root, { findings: { store: "repo" } });
    saveFindings(state, [finding()]);
    expect(has("findings.json")).toBe(true);
    await writeContextPack(root, { agentsMd: false });
    expect(readFileSync(state.p("SECURITY_CONTEXT.md"), "utf8")).toContain("Open findings now: 1");
    await findingsStore(state, "local");
    await writeContextPack(root, { agentsMd: false });
    expect(readFileSync(state.p("SECURITY_CONTEXT.md"), "utf8")).not.toContain("Open findings now");
  });

  it("does not move or hide anything because a setting changed", () => {
    state = levi(root);
    saveFindings(state, [finding()]);
    writeFileSync(state.p("config.yaml"), "version: 1\nfindings:\n  store: repo\n");
    expect(state.shared).toBe(false);
    expect(state.ledger().findings).toHaveLength(1);
    saveFindings(state, [finding()]);
    expect(has("findings.json")).toBe(false);
  });
});

describe("a project from before", () => {
  it("goes on as it was without a terminal, and says how to change it", async () => {
    earlier();
    await settleFindings(state, false);
    expect(io.err()).toContain("levi findings private");
    saveFindings(state, [finding(), finding({ fingerprint: "b" })]);
    state.writeReport("scan-2.md", "new");
    expect([has("findings.json"), has("reports/scan-2.md"), has("private/findings.json")]).toEqual([true, true, false]);
  });

  it("asks at a terminal, moves on a yes and does not ask again", async () => {
    earlier();
    answers.push("later", "local");
    await settleFindings(state, true);
    expect(has("findings.json")).toBe(true);
    await settleFindings(state, true);
    expect([has("findings.json"), has("reports"), has("private/reports/scan-1.md")]).toEqual([false, false, true]);
    expect(state.ledger().findings).toHaveLength(1);
    expect(io.err()).toContain("git still has 2 of these files");
    expect(git(root, "show", "HEAD:.levi/reports/scan-1.md")).toBe("old"); // history is left alone
    await settleFindings(state, true);
    expect(asked).toHaveLength(2);
  });

  it("remembers that the team shares them, and keeps the rest of the config", async () => {
    earlier();
    writeFileSync(state.p("config.yaml"), "version: 1\n# ours\ntriage:\n  verifiers: 1 # cheap\n");
    answers.push("repo");
    await settleFindings(state, true);
    expect(readFileSync(state.p("config.yaml"), "utf8")).toMatch(/# ours\ntriage:\n {2}verifiers: 1 # cheap\nfindings:\n {2}store: repo/);
    expect(has("findings.json")).toBe(true);
    await settleFindings(state, true);
    expect(asked).toHaveLength(1);
  });

  it("overwrites nothing, and goes back", async () => {
    earlier();
    mkdirSync(state.p("private/reports"), { recursive: true });
    writeFileSync(state.p("private/reports/scan-1.md"), "other");
    expect(await findingsStore(state, "local")).toBe(2);
    expect(io.err()).toContain(".levi/reports/scan-1.md");
    expect([readFileSync(state.p("reports/scan-1.md"), "utf8"), readFileSync(state.p("private/reports/scan-1.md"), "utf8")]).toEqual(["old", "other"]);
    await findingsStore(state, "repo");
    expect([has("findings.json"), has("private/findings.json")]).toEqual([true, false]);
    expect(io.err()).toContain("not for a public repository");
  });
});
