import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { doctor } from "../src/commands/doctor.js";
import { applyProfile, init, parseProfile } from "../src/commands/init.js";
import { ProjectState } from "../src/config/state.js";
import { loadUserConfigRaw, saveUserSettings, userConfigDir } from "../src/config/user.js";
import { resetTariffSettings } from "../src/knowledge/tariff.js";
import { agents } from "./agents.js";
import { answers, asked, capture, isolate, levi, programs, repo, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const threat = (id: string) => ({
  id,
  threat: `threat ${id}`,
  stride: ["tampering"],
  actor: "remote_unauth",
  impact: "high",
  likelihood: "likely",
  status: "unmitigated",
  owaspTop10: ["A05"],
  asvs: ["V1"],
});
const draft = (o: object = {}) =>
  JSON.stringify({
    system: "shop",
    context: "sells things",
    threats: [threat("T1"), threat("T2")],
    openQuestions: ["Who runs it?", "Any SLA?"],
    profile: { exposure: "internet", exposureEvidence: ["ingress"], dataSensitivity: ["pii"], asvsLevel: 2 },
    ...o,
  });

let io: ReturnType<typeof capture>;
let root: string;
const state = () => new ProjectState(root);

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  answers.length = asked.length = 0;
  setTty(false);
  agents({});
  write(userConfigDir(), { "config.yaml": "", "trust.json": "{}" });
  root = repo({ "package.json": '{"name":"shop","scripts":{"test":"node --test"},"dependencies":{"express":"5"}}', "package-lock.json": "{}" });
});

describe("levi init without a terminal", () => {
  it("lets the agent draft everything", async () => {
    write(root, {
      ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: someone/thing@v1\n",
      "k8s/ingress.yaml": "kind: Ingress\nmetadata:\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-scheme: internal\n",
    });
    const a = agents({ codex: () => draft() });
    await init(root, {});
    expect(io.err()).toContain("no terminal: auto mode");
    expect(io.err()).toMatch(/gap: no code scanning/);
    expect(io.err()).toMatch(/pipeline issue\(s\)/);
    expect(a.codex.calls[0]!.prompt).toContain("k8s/ingress.yaml");
    expect(state().threatModel()).toMatchObject({ system: "shop", provenance: { mode: "bootstrap", backend: "codex" } });
    expect(state().project()).toMatchObject({ exposure: "internet", profileBy: "agent", asvsLevel: 2, ciSecurity: { providers: ["github-actions"] } });
    expect(state().repoConfig().fix).toMatchObject({ testCommand: ["npm", "test"], regressionTests: { fileCommand: ["node", "--test", "{files}"] } });

    // a second run keeps the threat model and reports a new earlier report
    write(root, { "old.csv": "title,severity\nXSS,high\n" });
    await init(root, { report: [`audit:${path.join(root, "old.csv")}`, `${path.join(root, "old.csv")}`, "https://portal/x", "/nope.md"] });
    expect(io.err()).toContain("existing threat model kept");
    expect(io.err()).toContain("levi context add");
    expect(io.err()).toContain("already recorded, skipped");
    expect(io.err()).toContain("links are recorded, not fetched");
    expect(io.err()).toContain("/nope.md: /nope.md: no such file");
    expect(
      state()
        .priorReports()
        .reports.map((r) => [r.id, r.kind]),
    ).toEqual([
      ["R1", "audit"],
      ["R2", "other"],
    ]);
    await expect(init(root, { report: ["poem:x"] })).rejects.toThrow('unknown kind "poem"');
  });

  it("retries an answer that does not fit, then goes on without a draft", async () => {
    const replies = ["no json", '{"system":1}'];
    let a = agents({ codex: () => replies.shift() ?? "" });
    await init(root, {});
    expect(a.codex.calls[1]!.prompt).toContain("Your previous JSON was invalid");
    expect(io.err()).toContain("did not match the threat-model schema: system:");
    expect(state().threatModel()).toBeNull(); // an empty one would look finished
    expect(io.err()).toContain("run `levi init` again");

    root = tmp();
    a = agents({});
    await init(root, { exposure: "internal" });
    expect(io.err()).toContain("not a git repository");
    expect(io.err()).toContain("no known languages");
    expect(io.err()).toContain("no agent available");
    expect(io.err()).toContain("no CI/CD pipelines found");
    expect(state().project()).toMatchObject({ exposure: "internal", exposureEvidence: ["stated by the owner"] });
  });

  it("falls back to what deployment files say, and to not knowing", async () => {
    await init(root, { mode: "interview" });
    expect(io.err()).toContain("skipping the interview");
    expect(io.err()).toContain("could not tell whether this is public or internal");
    write(root, { "k8s/ingress.yaml": "metadata:\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-scheme: internal\n" });
    await init(root, { agent: false });
    expect(state().project().exposure).toBe("internal");
  });

  it("sends a report to the agent only when it must read text", async () => {
    write(root, { "pentest.md": "# Report\nSQL injection in login" });
    const a = agents({
      codex: (t) =>
        t.system.includes("extract findings") ? '{"vendor":"Acme","findings":[{"id":"PT-1","title":"SQLi","severity":"high","status":"open"},{"title":"old","status":"fixed"}]}' : draft(),
    });
    await init(root, { report: [path.join(root, "pentest.md")] });
    expect(a.codex.calls[0]!.label).toBe("extract report findings");
    expect(io.err()).toContain("R1 pentest from Acme: 2 findings (1 not marked fixed) [agent]");
    expect(a.codex.calls[1]!.prompt).toContain("PT-1 HIGH open");
  });

  it("only renders with --render", async () => {
    await expect(init(root, { render: true })).rejects.toThrow("no .levi/threat-model.yaml to render");
    agents({ codex: () => draft() });
    await init(root, {});
    writeFileSync(state().p("threat-model.md"), "");
    await init(root, { render: true });
    expect(readFileSync(state().p("threat-model.md"), "utf8")).toContain("# Threat model: shop");
  });

  it("goes on when the security context cannot be written", async () => {
    write(root, { ".levi/SECURITY_CONTEXT.md/x": "" });
    await init(root, {});
    expect(io.err()).toContain("security context not written");
  });
});

describe("levi init at a terminal", () => {
  beforeEach(() => setTty(true));
  const agentSetup = ["codex", "gpt-x", ""];

  it("asks, and records what the owner says", async () => {
    write(root, { "report.txt": "text" });
    const a = agents({ codex: (t) => (t.system.includes("extract findings") ? '{"findings":[]}' : draft()) });
    answers.push(
      "guided",
      ...agentSetup,
      ["pentest"],
      path.join(root, "report.txt"),
      "", // earlier reports
      true, // may be sent to the agent
      "repo",
      (o: { default: string }) => (expect(o.default).toBe("internet"), "internet"),
      ["pii"],
      "OIDC",
      "AWS",
      3,
      "npm run check",
      "node --test {files}",
      "the platform team",
      "", // open questions
      ["T2"],
      true,
      "Security team",
    );
    await init(root, {});
    expect(answers).toEqual([]);
    expect(loadUserConfigRaw()).toMatchObject({ backends: { codex: { model: "gpt-x" } } });
    const tm = state().threatModel()!;
    expect(tm).toMatchObject({
      openQuestions: ["Any SLA?"],
      provenance: { mode: "bootstrap-then-interview", owner: "Security team" },
      deprioritized: [{ threat: "T2 threat T2", reason: "owner: does not apply" }],
    });
    expect(tm.context).toContain("Q: Who runs it?\n  A: the platform team");
    expect(tm.threats.map((t) => t.id)).toEqual(["T1"]);
    expect(state().project()).toMatchObject({ profileBy: "owner", asvsLevel: 3, authModel: "OIDC", exposureEvidence: ["ingress", "confirmed by the owner"] });
    expect(state().config().fix.testCommand).toEqual(["npm", "run", "check"]); // typed by you: trusted
    expect(io.err()).toContain("saved .levi/prior-reports.yaml");
    expect(a.codex.calls).toHaveLength(2);
  });

  it("continues with the interview when there is no agent, and keeps answers", async () => {
    levi(root, {}, { name: "shop", exposure: "library", profileBy: "owner", dataSensitivity: ["none"] });
    state().savePriorReports({ version: 1, reports: [{ id: "R4", kind: "audit", title: "", vendor: "", date: "", source: "x", extraction: "none", addedAt: "", findings: [] }] }, "local");
    answers.push("guided", "ollama", "", ["other"], "https://x.example/r", "", "local", "unknown", [], "", "", 1, "", "", false);
    await init(root, {});
    expect(answers).toEqual([]);
    expect(io.err()).toContain("continuing with the interview only");
    expect(io.err()).toContain("already recorded: R4 audit (0 findings)");
    expect(
      state()
        .priorReports()
        .reports.map((r) => r.id),
    ).toEqual(["R4", "R5"]);
    expect(state().config().fix.testCommand).toBeUndefined();
    expect(state().project()).toMatchObject({ exposure: "unknown", exposureEvidence: [] });
    expect(asked[0]).toBe("How do you want to set up levi for this project?");
  });

  it("does not send a report without consent", async () => {
    write(root, { "report.txt": "text" });
    const a = agents({ ollama: () => draft() });
    answers.push("guided", "ollama", "", ["other"], path.join(root, "report.txt"), "", false, "local", "internal", [], "", "", 1, "", "", "", "", [], false);
    await init(root, {});
    expect(asked.find((q) => q.startsWith("Send the text"))).toContain("stays on this machine");
    expect(a.ollama.calls).toHaveLength(1);
    expect(io.err()).toContain("no agent read it, so nothing was extracted. Not kept");
    expect(state().project().exposureEvidence).toEqual(["stated by the owner"]);
  });
});

it("reads the agent's profile leniently", () => {
  expect(parseProfile(null)).toEqual({});
  expect(parseProfile({ exposure: "unknown", exposureEvidence: ["x"], dataSensitivity: ["bogus"], authModel: " a\n b ", deployTarget: "k8s", asvsLevel: 9 })).toEqual({
    authModel: "a b",
    deployTarget: "k8s",
  });
  expect(parseProfile({ exposure: "internal", exposureEvidence: "no", dataSensitivity: ["pii", "pii"] })).toEqual({ exposure: "internal", dataSensitivity: ["pii"] });
  const owner = { profileBy: "owner" } as never;
  expect(applyProfile(owner, { asvsLevel: 3 })).toBe(owner);
});

describe("levi doctor", () => {
  it("reports a bare machine", async () => {
    programs.set("git", () => "git version 2");
    expect(await doctor(tmp(), {})).toBe(1);
    expect(io.out()).toContain("✗ sast");
    expect(io.out()).toContain("not initialised — run `levi init`");
    expect(io.out()).toContain("not configured — set knowledge.tariff.url");
    expect(io.out()).toMatch(/✗ fix .*no backend available/);
  });

  it("reports a ready one", async () => {
    for (const t of ["opengrep", "gitleaks", "cryptogrep"]) programs.set(t, () => `${t} 1.0`);
    programs.set("gh", (a) => (a[0] === "extension" ? "gh secure\tGitHubSecurityLab/gh-secure\tv2.0\n" : "ok"));
    agents({ codex: () => "", ollama: () => "" });
    levi(root, { knowledge: { tariff: { url: "https://repo.example" } } } as never);
    process.env.SOCKET_API_KEY = "test";
    expect(await doctor(root, {})).toBe(0);
    expect(io.out()).toMatch(/✓ gh-secure .*v2.0/);
    expect(io.out()).toContain("logged in");
    expect(io.out()).toContain("(the repo config's url is ignored)");
    expect(io.out()).toMatch(/✓ verify .*Ollama.*on this machine.*then/);
    expect(io.out()).toMatch(/✓ fix .*→ OpenAI/);
    programs.set("gh", () => ({ exitCode: 1 }));
    await doctor(root, { json: true });
    const json = JSON.parse(io.out().slice(io.out().lastIndexOf('{\n  "checks"')));
    expect(json.checks.find((c: { name: string }) => c.name === "gh auth").detail).toContain("not logged in");
    expect(json.checks.find((c: { name: string }) => c.name === "gh-secure").detail).toContain("missing");
    expect(json.routes.length).toBeGreaterThan(5);
    delete process.env.SOCKET_API_KEY;
  });

  it("reports Tariff's state", async () => {
    process.env.LEVI_TARIFF_URL = "https://tariff.example";
    const detail = async (reply: unknown) => {
      resetTariffSettings();
      stubFetch([[/v1\/sources/, reply]]);
      await doctor(root, {});
      return io
        .out()
        .split("\n")
        .filter((l) => l.includes(" tariff "))
        .at(-1);
    };
    expect(await detail({ sources: [{ id: "osv", stale: true, items: 1 }] })).toContain("https://tariff.example (env), 1 sources; stale: osv");
    expect(await detail({ sources: [] })).toMatch(/✓ tariff .*0 sources$/);
    expect(await detail(new Error("refused"))).toContain("unreachable: refused");
    process.env.LEVI_TARIFF_URL = "off";
    resetTariffSettings();
  });

  it("prints this computer's package settings only when asked, and stores nothing", async () => {
    const { HOME } = process.env;
    process.env.HOME = tmp();
    const at = path.join(process.env.HOME, ".yarnrc.yml");
    try {
      expect(await doctor(root, { packageSettings: true })).toBe(0);
      expect(io.out()).toContain("nothing to report");
      writeFileSync(at, "enableScripts: true\nnpmAuthToken: hunter2\n");
      write(process.env.HOME, { ".npmrc": "min-release-age=7\n" });
      await doctor(root, { packageSettings: true });
      expect(io.out()).toMatch(/✓ npm waits before it installs new releases ~\/\.npmrc/);
      expect(io.out()).toMatch(/! enableScripts: true .*~\/\.yarnrc\.yml/);
      const before = io.out().length;
      await doctor(root, { packageSettings: true, json: true });
      expect(JSON.parse(io.out().slice(before))).toContainEqual({ file: "~/.yarnrc.yml", ok: false, text: "a registry login is stored in plain text" });
      expect(io.out()).not.toContain("hunter2");
      expect(state().exists()).toBe(false);
    } finally {
      process.env.HOME = HOME;
    }
  });

  it("fails when the config requires a sandbox and there is none", async () => {
    const { resetSandboxProbe } = await import("../src/agents/sandbox.js");
    programs.set("git", () => "git version 2").set("opengrep", () => "opengrep 1.0");
    const line = async (mode: string) => {
      resetSandboxProbe();
      // Yours to set: a repository cannot switch the sandbox off.
      write(userConfigDir(), { "config.yaml": `agents:\n  sandbox:\n    mode: "${mode}"\n` });
      const code = await doctor(root, {});
      return [
        code,
        io
          .out()
          .split("\n")
          .filter((l) => l.includes("agent sandbox"))
          .at(-1)!
          .slice(0, 1),
      ];
    };
    expect(await line("require")).toEqual([1, "✗"]);
    expect(await line("off")).toEqual([0, "!"]);
    expect(io.out()).toContain('off (agents.sandbox.mode: "off")');
    if (process.platform === "linux") {
      programs.set("bwrap", () => "");
      expect(await line("require")).toEqual([0, "✓"]);
    }
    resetSandboxProbe();
    const exec = await import("../src/util/exec.js");
    vi.spyOn(exec, "versionOf").mockImplementation(async (c) => (c === "opengrep" ? "1.0" : null));
    expect(await doctor(root, {})).toBe(1);
    expect(io.out()).toMatch(/✗ git .*missing — install git/);
  });

  it("warns about the snap build of semgrep", async () => {
    const exec = await import("../src/util/exec.js");
    vi.spyOn(exec, "which").mockImplementation(async (c) => (c === "semgrep" ? "/snap/bin/semgrep" : null));
    await doctor(tmp(), {});
    expect(io.out()).toContain("snap confinement");
  });
});

it("asks for the agent with a deep order set, and forgets a blank model", async () => {
  setTty(true);
  saveUserSettings([
    [["agents", "deep"], ["codex"]],
    [["backends", "codex", "model"], "old"],
  ]);
  agents({ codex: () => "" });
  const { setupAgent } = await import("../src/commands/agent-setup.js");
  answers.push(
    (o: { default: string; choices: Array<{ name: string }> }) => {
      expect(o.default).toBe("codex");
      expect(o.choices.map((c) => c.name)).toContain("claude-code (not available: not here)");
      return "codex";
    },
    " ",
    "small",
  );
  await setupAgent(new ProjectState(root).config());
  expect(loadUserConfigRaw()).toMatchObject({ agents: { deep: ["codex"] }, backends: { codex: { lightModel: "small" } } });
  expect((loadUserConfigRaw() as { backends: { codex: object } }).backends.codex).not.toHaveProperty("model");
});
