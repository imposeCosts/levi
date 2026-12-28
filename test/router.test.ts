import { describe, expect, it } from "vitest";
import { classifyFailure, roleOrder, tierOrder, withLightModel } from "../src/agents/router.js";
import { Config } from "../src/config/schema.js";

describe("agent router", () => {
  const cfg = Config.parse({});

  it("puts local models first for light roles only", () => {
    expect(tierOrder("deep", cfg)).toEqual(["claude-code", "codex", "anthropic-api", "ollama", "opencode"]);
    expect(tierOrder("light", cfg)[0]).toBe("ollama");
    expect(tierOrder("light", Config.parse({ agents: { preferLocal: false } }))[0]).toBe("claude-code");
    const remote = Config.parse({ backends: { ollama: { host: "https://gpu.example.net" } } });
    expect(tierOrder("light", remote)[0]).toBe("claude-code");
    const ocLocal = Config.parse({ backends: { opencode: { model: "ollama/qwen4" } } });
    expect(tierOrder("light", ocLocal).slice(0, 2)).toEqual(["ollama", "opencode"]);
  });

  it("honours pinned roles, explicit orders and single mode", () => {
    const c = Config.parse({ agents: { roles: { fix: "codex" }, deep: ["anthropic-api", "claude-code"] } });
    expect(roleOrder("fix", c)).toEqual(["codex", "anthropic-api", "claude-code"]);
    expect(roleOrder("plan", c)).toEqual(["anthropic-api", "claude-code"]);
    expect(roleOrder("verify", Config.parse({ agents: { mode: "single" } }))[0]).toBe("claude-code");
  });

  it("swaps in the light model for light roles", () => {
    expect(withLightModel("claude-code", cfg).backends.claudeCode.model).toBe("sonnet");
    expect(withLightModel("anthropic-api", cfg).backends.anthropic.model).toBe("claude-sonnet-5-6");
    expect(withLightModel("codex", cfg)).toBe(cfg); // no lightModel set
    expect(withLightModel("ollama", cfg)).toBe(cfg);
  });

  it("classifies failures worth a fallback", () => {
    expect(classifyFailure("API error 429: rate limit exceeded")).toBe("rate_limit");
    expect(classifyFailure("Claude AI usage limit reached")).toBe("rate_limit");
    expect(classifyFailure("Invalid API key · Please run /login")).toBe("auth");
    expect(classifyFailure("spawn codex ENOENT")).toBe("unavailable");
    expect(classifyFailure("connect ECONNREFUSED 127.0.0.1:11434")).toBe("unavailable");
    expect(classifyFailure("the model returned no JSON")).toBe("other");
  });

  it("knows the spent-limit wording of every backend", () => {
    for (const m of [
      "You've hit your 5-hour limit · resets 5:40pm (Africa/Johannesburg)",
      "You've hit your session limit",
      "You've hit your weekly limit",
      "5-hour limit reached - resets 3:45pm",
      "Usage limit reached · wrapping up",
      "Server is temporarily limiting requests",
      "codex exec failed (exit 1): You've hit your usage limit… try again at 6pm",
      "codex exec failed (exit 1): Your workspace is out of credits",
      "You hit your spend cap set in your workspace",
      "Selected model is at capacity",
      "exceeded retry limit, last status: 429 Too Many Requests",
      "Quota exceeded. Check your plan and billing details.",
      "The usage limit has been reached",
      "cursor-agent: model usage limit reached. Try a different model",
      "opencode failed: provider.rate-limit",
      "opencode failed: provider.quota",
      "opencode failed: provider.free-limit",
      "OpenCode Go usage limit reached (weekly, resets in 1d 21h)",
      "Anthropic credit balance too low",
    ])
      expect(classifyFailure(m)).toBe("rate_limit");
    // Not limits: ordinary failures stay where they are.
    expect(classifyFailure("claude failed: error_max_turns")).toBe("other");
    expect(classifyFailure("cursor-agent failed (exit 3): not logged in")).toBe("auth");
    expect(classifyFailure("codex exec failed (exit 2): boom")).toBe("other");
  });
});

describe("agent router with scripted backends", async () => {
  const { setTestBackend } = await import("../src/agents/backend.js");
  const { backendFor, backendsFor, resetAvailability } = await import("../src/agents/router.js");
  const { fakeBackend } = await import("./fake-backend.js");
  const { mkdtempSync } = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const names = ["claude-code", "codex", "anthropic-api", "ollama", "opencode", "cursor"] as const;
  const task = (role: "verify" | "fix" | "review" | "plan") => ({
    role,
    system: "s",
    prompt: "p",
    ctx: { root: mkdtempSync(path.join(os.tmpdir(), "levi-route-")), cfg: Config.parse({}), depPolicy: {} as never, workDir: "/tmp" },
    stateRoot: "/tmp",
  });
  const setup = (map: Partial<Record<(typeof names)[number], ReturnType<typeof fakeBackend>>>) => {
    resetAvailability();
    for (const n of names) setTestBackend(n, map[n] ?? fakeBackend(n, () => "", { unavailable: "not here" }));
  };

  it("falls back after a rate limit", async () => {
    const cc = fakeBackend("claude-code", () => {
      throw new Error("API error 429 rate limit");
    });
    const cx = fakeBackend("codex", () => "ok from codex");
    setup({ "claude-code": cc, codex: cx });
    const b = await backendFor("plan", Config.parse({}));
    expect((await b.run(task("plan"))).text).toBe("ok from codex");
    expect(cc.calls).toHaveLength(1);
  });

  it("does not fall back on ordinary errors, or with -b", async () => {
    const cc = fakeBackend("claude-code", () => {
      throw new Error("bad JSON");
    });
    setup({ "claude-code": cc, codex: fakeBackend("codex", () => "x") });
    await expect((await backendFor("plan", Config.parse({}))).run(task("plan"))).rejects.toThrow("bad JSON");
    const forced = await backendFor("plan", Config.parse({}), { override: "codex" });
    expect(forced.name).toBe("codex");
  });

  it("sends the reviewer elsewhere and spreads votes", async () => {
    setup({ "claude-code": fakeBackend("claude-code", () => "a"), codex: fakeBackend("codex", () => "b"), ollama: fakeBackend("ollama", () => "c") });
    expect((await backendFor("review", Config.parse({}), { avoid: ["claude-code"] })).name).toBe("codex");
    const voters = await backendsFor("verify", Config.parse({ triage: { verifiers: 3 } }), 3);
    expect(voters.map((v) => v.name)).toEqual(["ollama", "claude-code", "codex"]);
  });

  it("runs light roles with the light model", async () => {
    const cc = fakeBackend("claude-code", () => "ok");
    setup({ "claude-code": cc });
    await (await backendFor("verify", Config.parse({}))).run(task("verify"));
    expect(cc.calls[0]!.ctx.cfg.backends.claudeCode.model).toBe("sonnet");
    for (const n of names) setTestBackend(n, null);
    resetAvailability();
  });
});
