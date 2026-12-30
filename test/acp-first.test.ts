import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { acpFirst, resetAcp } from "../src/agents/acp/first.js";
import type { AgentResult, AgentSession, AgentTask } from "../src/agents/backend.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { effectiveConfig } from "../src/config/user.js";
import { capture, isolate, repo } from "./support.js";

/** ACP first, the program's command line as the backup. */
isolate();
let err: () => string;
beforeEach(() => {
  resetAcp();
  vi.restoreAllMocks();
  ({ err } = capture());
});
const task = (transport?: "acp" | "cli", session?: AgentSession): AgentTask => ({
  role: "verify",
  system: "",
  prompt: "",
  session,
  ctx: { root: "/r", cfg: Config.parse(transport ? { backends: { transport } } : {}), depPolicy: DepPolicy.parse({}), workDir: path.join("/r", ".levi") },
  stateRoot: "/r",
});
const result = (text: string): AgentResult => ({ text, backend: "opencode" });
const cli = () => vi.fn(async () => result("cli"));
const broken = () =>
  vi.fn(async (): Promise<AgentResult> => {
    throw new Error("no such command: acp\nusage: …");
  });

describe("ACP with the command line as backup", () => {
  it("is the default", async () => {
    const backup = cli();
    expect(Config.parse({}).backends.transport).toBe("acp");
    expect((await acpFirst("x", task(), async () => result("acp"), backup)).text).toBe("acp");
    expect(backup).not.toHaveBeenCalled();
    expect(err()).toBe("");
  });

  it("does not touch ACP when set to cli", async () => {
    const acp = broken();
    expect((await acpFirst("x", task("cli"), acp, cli())).text).toBe("cli");
    expect(acp).not.toHaveBeenCalled();
  });

  it("uses the command line when ACP cannot start, says so once and does not try again", async () => {
    const acp = broken();
    for (let i = 0; i < 3; i++) expect((await acpFirst("x", task(), acp, cli())).text).toBe("cli");
    expect(acp).toHaveBeenCalledTimes(1);
    expect(err().match(/x: using its command line, because ACP did not start: no such command: acp$/gm)).toHaveLength(1);
    // Another program is not affected.
    expect((await acpFirst("y", task(), async () => result("acp"), cli())).text).toBe("acp");
  });

  it("says so once when several tasks fail at the same time", async () => {
    await Promise.all([1, 2, 3].map(() => acpFirst("x", task(), broken(), cli())));
    expect(err().match(/did not start/g)).toHaveLength(1);
  });

  it("does not run the task twice once the prompt was sent", async () => {
    const backup = cli();
    const acp = vi.fn(async (prompted: () => void): Promise<AgentResult> => {
      prompted();
      throw new Error("crashed");
    });
    await expect(acpFirst("x", task(), acp, backup)).rejects.toThrow("crashed");
    expect(backup).not.toHaveBeenCalled();
    // ACP itself works, so the next task uses it.
    await expect(acpFirst("x", task(), acp, backup)).rejects.toThrow("crashed");
    expect(acp).toHaveBeenCalledTimes(2);
  });

  it("starts a new session on the command line, which cannot continue one made over ACP", async () => {
    const session: AgentSession = { id: "acp-1", contextLeft: 50 };
    let seen: AgentSession | undefined;
    await acpFirst("x", task("acp", session), broken(), async () => {
      seen = { ...session };
      session.id = "cli-1";
      return result("cli");
    });
    expect(seen).toEqual({ id: undefined, contextLeft: undefined });
    // From then on it is a session of the command line, and is kept.
    await acpFirst("x", task("acp", session), broken(), async () => result("cli"));
    expect(session.id).toBe("cli-1");
  });

  it("passes on what the command line says when that fails too", async () => {
    await expect(
      acpFirst("x", task(), broken(), async () => {
        throw new Error("not logged in");
      }),
    ).rejects.toThrow("not logged in");
  });

  it("a project may choose, and your own setting wins", async () => {
    const root = repo({ "a.js": "x\n" });
    expect(effectiveConfig(root, { backends: { transport: "cli" } }).backends.transport).toBe("cli");
    expect(effectiveConfig(root, {}).backends.transport).toBe("acp");
  });
});
