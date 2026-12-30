import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { classifyFailure, resetAvailability } from "../src/agents/router.js";
import { getBackend, setTestBackend } from "../src/agents/backend.js";
import { bwrapArgs } from "../src/agents/sandbox.js";
import { missingKeys, passEnvHint } from "../src/agents/opencode-keys.js";
import { applyPlan } from "../src/commands/autopilot.js";
import { doctor } from "../src/commands/doctor.js";
import { init, isEmptyThreatModel } from "../src/commands/init.js";
import { fixSystem, reviewSystem } from "../src/agents/prompts.js";
import { BackendName, Config } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import { acceptsOptions } from "../src/fix/option-injection.js";
import { workFor } from "../src/commands/autopilot.js";
import { countReviews, reviewedBy, reviewNote } from "../src/fix/reviewed.js";
import { supportedVersion } from "../src/deps/add.js";
import { Pace } from "../src/mcp/pace.js";
import { humanSteps } from "../src/report/plain.js";
import type { Plan, PlanItem, RefTarget } from "../src/plan/plan.js";
import { agents } from "./agents.js";
import { capture, finding, isolate, levi, programs, repo, sarif, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const KEY = "ACME_API_KEY";
const SECRET = "not-a-real-value-123";
let io: ReturnType<typeof capture>;

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  setTty(false);
  process.env.XDG_CONFIG_HOME = tmp();
  delete process.env[KEY];
  agents({});
});

const opencodeConfig = (text: string) => write(process.env.XDG_CONFIG_HOME!, { "opencode/opencode.jsonc": text });
const withModel = (o: object = {}) => Config.parse({ backends: { opencode: { model: "acme/m", ...o } } });

describe("a key that opencode reads from the environment", () => {
  const provider = `{ // mine\n "provider": { "acme": { "options": { "apiKey": "{env:${KEY}}" } }, "other": { "options": { "apiKey": "{env:OTHER_API_KEY}" } } }, }`;

  it("is reported before a run, by name only, until it is allowed", async () => {
    opencodeConfig(provider);
    expect(missingKeys(withModel())).toEqual([]); // not set: nothing that levi holds back
    process.env[KEY] = SECRET;
    process.env.OTHER_API_KEY = SECRET;
    expect(missingKeys(withModel())).toEqual([KEY]);
    expect(missingKeys(withModel({ passEnv: [KEY] }))).toEqual([]);
    expect(missingKeys(withModel({ model: "__proto__/x" }))).toEqual([]);
    expect(missingKeys(withModel({ model: undefined }))).toEqual([]);
    // No model set: opencode takes the one used last.
    write(process.env.XDG_STATE_HOME!, { "opencode/model.json": JSON.stringify({ recent: [{ providerID: "acme", modelID: "m" }] }) });
    expect(missingKeys(withModel({ model: undefined }))).toEqual([KEY]);
    write(process.env.XDG_STATE_HOME!, { "opencode/model.json": "rubbish" });
    expect(missingKeys(withModel({ model: undefined }))).toEqual([]);
    delete process.env.OTHER_API_KEY;

    for (const n of BackendName.options) if (n === "opencode") setTestBackend(n, null);
    resetAvailability();
    programs.set("opencode", () => "2.0");
    const root = repo();
    levi(root, { backends: { opencode: { model: "acme/m" } } } as never);
    await doctor(root, {});
    expect(io.out()).toMatch(/! backend:opencode .*passEnv: \[ACME_API_KEY\]/);
    expect(io.out()).not.toContain(SECRET);
  });

  it("survives settings it cannot read", () => {
    process.env[KEY] = SECRET;
    for (const bad of ["", "{", "[]", "null", '{"provider":[1]}', '{"provider":{"acme":null}}']) {
      opencodeConfig(bad);
      expect(missingKeys(withModel())).toEqual([]);
    }
  });

  it("is named when the login fails, and only then", async () => {
    setTestBackend("opencode", null);
    process.env[KEY] = SECRET; // a provider opencode knows by itself: nothing in its settings
    const b = await getBackend("opencode");
    const run = (cfg: Config) => b.run({ role: "verify", system: "", prompt: "", stateRoot: root, ctx: { root, cfg, depPolicy: new ProjectState(root).depPolicy(), workDir: root } });
    const root = repo();
    levi(root);
    programs.set("opencode", () => `${JSON.stringify({ type: "error", error: { message: "Not authenticated" } })}\n`);
    const e = await run(withModel({ passEnv: ["X_KEY"] })).catch((x: Error) => x.message);
    expect(e).toContain("Not authenticated");
    expect(e).toContain("passEnv: [X_KEY, ACME_API_KEY]");
    expect(e).not.toContain(SECRET);
    delete process.env[KEY];
    await expect(run(withModel())).rejects.toThrow("opencode auth login");
    programs.set("opencode", () => `${JSON.stringify({ type: "error", error: { message: "bad" } })}\n`);
    await expect(run(withModel())).rejects.toThrow(/^opencode failed: bad$/);
    expect(classifyFailure("opencode failed: Not authenticated")).toBe("auth");
    expect(passEnvHint(Config.parse({}))).toContain("opencode auth login");
  });
});

describe("a threat model without a draft", () => {
  const good = JSON.stringify({ system: "shop", context: "sells", threats: [], openQuestions: ["q?"] });

  it("is not saved when the agent fails, and the next run drafts", async () => {
    const root = repo({ "package.json": '{"name":"shop"}' });
    const state = new ProjectState(root);
    agents({
      codex: () => {
        throw new Error("Not authenticated");
      },
    });
    await init(root, {});
    expect(state.threatModel()).toBeNull();
    expect(state.exists()).toBe(true);
    expect(io.err()).toContain("there is no threat model yet");
    agents({ codex: () => good });
    await init(root, {});
    expect(state.threatModel()!.context).toBe("sells");
  });

  it("is drafted again when an earlier version saved an empty one; what a person wrote stays", async () => {
    const root = repo({ "package.json": '{"name":"shop"}' });
    const state = new ProjectState(root);
    await init(root, { mode: "interview" });
    const empty = state.threatModel()!;
    expect(isEmptyThreatModel(empty)).toBe(true);
    state.saveThreatModel({ ...empty, provenance: { ...empty.provenance, owner: "Team A" } });
    agents({ codex: () => good });
    await init(root, {});
    expect(state.threatModel()).toMatchObject({ context: "sells", provenance: { mode: "bootstrap", owner: "Team A" } });

    const mine = { ...empty, context: "I wrote this" };
    expect(isEmptyThreatModel(mine)).toBe(false);
    state.saveThreatModel(mine);
    await init(root, {});
    expect(state.threatModel()!.context).toBe("I wrote this");
  });
});

describe("a package that waits", () => {
  const steps = (gate: object, note?: string) => {
    const item = { id: "P1", kind: "dependency", refs: ["A"] } as unknown as PlanItem;
    const ref = { ref: "A", kind: "dependency", label: "l", dep: { final: "hold", candidate: { name: "x" }, gate: { reasons: [], signals: [], ...gate }, note } } as unknown as RefTarget;
    const work = { ...item, manualSteps: [], title: "t" } as PlanItem;
    return humanSteps(work, { items: [work], context: { refs: [ref] } } as unknown as Plan)[0]!;
  };
  it("says to wait only when waiting helps", () => {
    expect(steps({ signals: ["published by a, previous version by b", "version is deprecated"] })).toMatch(/Do not wait.*supported version/);
    expect(steps({ reasons: ["published 1.0 days ago (cooldown 7d)"] })).toContain("again in a week");
    expect(steps({ reasons: ["licence GPL-3.0 is not allowed by the policy"] })).toContain("licence");
    expect(steps({ reasons: ["no supply-chain source could be reached"] })).toContain("could not be checked");
    expect(steps({}, "needs review, but no agent backend is available")).toContain("could not be checked");
    const other = steps({ signals: ["new install script(s): `curl evil`"] });
    expect(other).toContain("yourself");
    expect(other).not.toContain("curl");
    expect(other).not.toContain("week");
  });

  it("does not send you after a package that levi updates in another item", () => {
    const item = (id: string, ref: string) => ({ id, kind: "dependency", title: "t", priority: "now", refs: [ref], manualSteps: [] }) as unknown as PlanItem;
    const plan = (final: string) =>
      ({
        items: [item("P1", "A"), item("P2", "B")],
        context: {
          refs: [
            { ref: "A", kind: "finding", label: "l", finding: finding({ tool: "osv-scanner", packageName: "x", file: "package-lock.json" }) },
            { ref: "B", kind: "dependency", label: "l", dep: { final, candidate: { name: "x" }, gate: { reasons: [], signals: [] } } },
          ],
        },
      }) as unknown as Plan;
    expect(humanSteps(plan("allow").items[0]!, plan("allow"))[0]).toMatch(/^No extra work: levi updates x/);
    expect(humanSteps(plan("hold").items[0]!, plan("hold"))[0]).toContain("package-lock.json");
  });

  it("steps over a deprecated fix, within the same major version", async () => {
    const versions = { "4.17.20": {}, "4.18.0": { deprecated: "bad" }, "4.18.1-rc.1": {}, "4.18.1": {}, "4.19.0": {}, "5.0.0": {} };
    stubFetch([
      [/registry\.npmjs\.org\/x$/, { versions, "dist-tags": { latest: "4.18.1" } }],
      [/registry\.npmjs\.org\/last$/, { versions: { "1.0.0": { deprecated: "all" }, "2.0.0": {} } }],
      [/registry\.npmjs\.org\/down$/, new Error("down")],
    ]);
    expect(await supportedVersion("npm", "x", "4.18.0")).toBe("4.18.1");
    expect(await supportedVersion("npm", "x", "4.17.20")).toBe("4.17.20");
    expect(await supportedVersion("npm", "last", "1.0.0")).toBe("1.0.0");
    expect(await supportedVersion("npm", "down", "1.0.0")).toBe("1.0.0");
    expect(await supportedVersion("pypi", "x", "4.18.0")).toBe("4.18.0");
  });
});

describe("who reviewed a fix", () => {
  it("tells the same model from another one", () => {
    const cfg = Config.parse({ backends: { opencode: { model: "acme/m" }, cursor: { model: "acme/m" }, codex: { model: "g" } } });
    expect(reviewedBy(cfg, "opencode", "opencode")).toBe("same");
    expect(reviewedBy(cfg, "opencode", "cursor")).toBe("same");
    expect(reviewedBy(cfg, "opencode", "codex")).toBe("other");
    expect(reviewedBy(cfg, "opencode", undefined)).toBe("none");
    expect(reviewNote(countReviews([undefined]))).toBe("");
  });

  const run = async (review: boolean, second: boolean) => {
    const root = repo({ "src/db.js": "bad\n", ".gitignore": ".levi/\n" });
    const state = levi(root, {
      scanners: { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, sca: false },
      fix: { review, regressionTests: { enabled: false } },
    } as never);
    programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "src/db.js"), "utf8").includes("bad") ? [{ ruleId: "js.sqli" }] : []));
    const reply = (t: { role: string; ctx: { root: string } }) => {
      if (t.role === "review") return "REVIEW: ACCEPT\nREASON: ok";
      write(t.ctx.root, { "src/db.js": "good\n" });
      return "<status>fixed</status><rationale>r</rationale>";
    };
    agents({ opencode: reply, ...(second ? { codex: reply } : {}) });
    const f = finding({ fingerprint: "F1", ruleId: "js.sqli", file: "src/db.js" });
    const item = { id: "P1", title: "t", priority: "now", kind: "code-fix", severity: "high", refs: ["A"], threats: [], why: "", approach: "", effort: "S", risk: "", manualSteps: [], commands: [] };
    const plan = {
      createdAt: "2026-01-01T00:00:00Z",
      project: "demo",
      items: [item],
      context: { refs: [{ ref: "A", kind: "finding", severity: "high", label: "l", finding: f }], stats: {} },
    } as unknown as Plan;
    expect(await applyPlan(root, plan, path.join(root, "plan.json"), { yes: true, rescan: false, context: false })).toBe(0);
    const file = readdirSync(state.reportsDir).find((x) => x.startsWith("secure-") && x.endsWith(".md"))!;
    return readFileSync(path.join(state.reportsDir, file), "utf8");
  };

  it("is in the report of levi secure --apply", async () => {
    const same = await run(true, false);
    expect(same).toContain("reviewed by the same model that wrote it");
    expect(same).not.toContain("second model");
    expect(io.err()).toContain("not an independent second opinion");
    const other = await run(true, true);
    expect(other).toContain("1 code change was reviewed blind by a second model.");
    expect(other).not.toContain("same model");
    expect(await run(false, false)).toContain("not reviewed by an agent");
  });

  it("the fixer and the reviewer look for values that a program reads as options", () => {
    expect(fixSystem(true)).toContain("start with `-`");
    expect(reviewSystem()).toContain("a leading `-`");
  });
});

describe("an agent that searches in circles", () => {
  it("hears that it repeats itself, and when its turns run out", () => {
    let t = 0;
    const p = new Pace(12, () => t);
    const turn = (tool: string, input: unknown) => {
      t += 1000;
      const n = p.before(tool, input);
      p.after();
      return n;
    };
    expect(turn("search_code", { pattern: "a" })).toBeUndefined();
    expect(turn("search_code", { pattern: "a" })).toContain("already made exactly this call");
    expect(turn("edit_file", { path: "a" })).toBeUndefined();
    expect(turn("search_code", { pattern: "a" })).toBeUndefined();
    expect(turn("edit_file", { path: "a" })).toBeUndefined(); // the same edit again is no repeat
    for (let i = 0; i < 3; i++) expect(turn("read_file", { path: String(i) })).toBeUndefined();
    expect(turn("read_file", { path: "z" })).toMatch(/About 3 of your 12 turns are left/);
  });

  it("counts calls made together as one turn, and has no limit unless told", () => {
    const p = new Pace(4, () => 0);
    expect(p.before("read_file", { path: "0" })).toMatch(/About 3/);
    for (let i = 1; i < 9; i++) expect(p.before("read_file", { path: String(i) })).toMatch(/About 3/);
    const free = new Pace();
    expect(free.before("read_file", {})).toBeUndefined();
  });
});

describe("the sandbox", () => {
  it("shows an agent its own settings where XDG variables put them, and nothing around them", () => {
    const mounts = (env: NodeJS.ProcessEnv) => bwrapArgs("opencode", process.execPath, { cwd: "/w", access: "hidden" }, { env });
    const moved = mounts({ XDG_CONFIG_HOME: "/data/conf" });
    expect(moved).toContain("/data/conf/opencode");
    expect(moved).not.toContain("/data/conf");
    expect(moved.some((a) => a.endsWith("/.local/share/opencode"))).toBe(true);
    expect(mounts({ XDG_CONFIG_HOME: "relative" }).some((a) => a.endsWith("/.config/opencode"))).toBe(true);
  });
});

describe("a command-injection fix that still accepts options", () => {
  const add = (...l: string[]) => ["--- a/x", "+++ b/x", " old", ...l.map((x) => `+${x}`)].join("\n");
  it("is recognised by its pattern", () => {
    const cwe = ["CWE-78"];
    for (const bad of ["!/^[a-zA-Z0-9.-]+$/.test(host)", "/^[a-zA-Z0-9.\\-]+$/", 're.match(r"^[\\w.-]{1,253}$", h)', "/^[^;|&]+$/"]) expect(acceptsOptions(cwe, add(bad)), bad).toBeTruthy();
    for (const ok of ["/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/", "/^[a-z0-9.]+$/", "isIP(host)", "/^[z-a]+$/"]) expect(acceptsOptions(cwe, add(ok)), ok).toBeNull();
    expect(acceptsOptions(cwe, add("/^[a-z-]+$/", 'execFile("git", ["log", "--", x])'))).toBeNull();
    expect(acceptsOptions(cwe, add("/^[a-z-]+$/", 'if (x.startsWith("-")) return'))).toBeNull();
    expect(acceptsOptions(cwe, " /^[a-z-]+$/")).toBeNull(); // not new
    expect(acceptsOptions(["CWE-89"], add("/^[a-z-]+$/"))).toBeNull();
  });

  it("goes back to the fixer once", async () => {
    const root = repo({ "src/db.js": "bad\n", ".gitignore": ".levi/\n" });
    const state = levi(root, {
      scanners: { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, sca: false },
      fix: { retries: 0, review: false, regressionTests: { enabled: false } },
    } as never);
    programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "src/db.js"), "utf8").includes("bad") ? [{ ruleId: "js.cmd" }] : []));
    const a = agents({
      codex: (t) => {
        write(t.ctx.root, { "src/db.js": "/^[a-z-]+$/.test(h)\n" });
        return "<status>fixed</status><rationale>r</rationale>";
      },
    });
    const f = finding({ fingerprint: "F1", ruleId: "js.cmd", file: "src/db.js", cwe: ["CWE-78"] });
    const item = { id: "P1", title: "t", priority: "now", kind: "code-fix", refs: ["A"], manualSteps: [], commands: [] };
    const plan = {
      createdAt: "2026-01-01T00:00:00Z",
      project: "demo",
      items: [item],
      context: { refs: [{ ref: "A", kind: "finding", severity: "high", label: "l", finding: f }], stats: {} },
    } as unknown as Plan;
    expect(await applyPlan(root, plan, path.join(root, "plan.json"), { yes: true, rescan: false, context: false })).toBe(0);
    expect(a.codex.calls).toHaveLength(2);
    expect(a.codex.calls[1]!.prompt).toContain('starts with "-"');
    expect(state.exists()).toBe(true);
  });
});

it("a package that the item itself updates is not listed as work by hand", () => {
  const item = { refs: ["A", "B", "C"] } as unknown as PlanItem;
  const vuln = (name: string) => finding({ tool: "osv-scanner", packageName: name, file: "package-lock.json" });
  const refs = [
    { ref: "A", kind: "finding", label: "x is vulnerable", finding: vuln("x") },
    { ref: "B", kind: "dependency", label: "x", dep: { final: "allow", candidate: { name: "x" } } },
    { ref: "C", kind: "finding", label: "y is vulnerable", finding: vuln("y") },
  ] as unknown as RefTarget[];
  expect(workFor(item, refs).manual).toEqual(["y is vulnerable"]);
});
