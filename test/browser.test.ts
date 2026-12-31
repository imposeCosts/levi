import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { browserUnavailable } from "../src/browser/app.js";
import { confinement, type Page } from "../src/browser/chrome.js";
import { play, wrongEvidence } from "../src/browser/script.js";
import { validate } from "../src/commands/validate.js";
import { Config } from "../src/config/schema.js";
import { untrustedSettings } from "../src/config/user.js";
import { toolsFor } from "../src/tools/registry.js";
import { inBrowser, prove, replay } from "../src/triage/browser.js";
import { agents } from "./agents.js";
import { json, xss } from "./browser-world.js";
import { capture, isolate, levi, programs, repo, saveFindings } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./browser-world.js")).browserExec(await orig()));
isolate();

let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
});

describe("what the browser agent may ask for", () => {
  /** A page on which nothing happens but what `on` says. */
  const page = (on: { dialogs?: (p: string) => string[]; left?: (p: string) => string[]; text?: (p: string) => string } = {}) => {
    let at = "";
    const record = { dialogs: [] as string[], left: [] as string[], errors: [] };
    const open = async (p: string) => {
      at = decodeURIComponent(p);
      record.dialogs = on.dialogs?.(at) ?? [];
      record.left = on.left?.(at) ?? [];
    };
    return { newVisitor: async () => {}, watch: () => {}, record, open, look: async () => ({ url: at, text: on.text?.(at) ?? "", html: "" }) } as unknown as Page;
  };
  const a = (reply: (t: AgentTask) => string) => ({ backend: agents({ codex: reply }).codex, ctx: { root: "/x", cfg: Config.parse({}) } as never, stateRoot: "/x", context: "" });
  const script = (o: object = {}) =>
    json({ testable: true, exploit: { steps: [{ do: "open", path: "/x?{{marker}}" }], evidence: { type: "dialog" } }, normal: { steps: [{ do: "open", path: "/ok" }], expect: "fine" }, ...o });
  const works = { dialogs: (p: string) => (p.startsWith("/x") ? [p] : []), text: () => "fine" };

  it("counts only when the exploit shows it, and normal use works without it", async () => {
    expect(
      (
        await prove(
          page(works),
          xss(),
          a(() => script()),
        )
      ).proof,
    ).toMatchObject({ exploit: { evidence: { type: "dialog" } } });
    for (const [p, why] of [
      [page({ text: () => "fine" }), "the exploit did not show its evidence"],
      [page({ dialogs: () => ["always the same"], text: () => "fine" }), "the exploit did not show its evidence"], // not this run's marker
      [page({ ...works, text: () => "" }), "normal use did not work"],
    ] as const)
      expect(
        await prove(
          p,
          xss(),
          a(() => script()),
        ),
      ).toEqual({ proof: null, why });
    // A text that is always there proves nothing.
    const always = script({ exploit: { steps: [{ do: "open", path: "/x" }], evidence: { type: "text", text: "fine" } } });
    expect(
      await prove(
        page(works),
        xss({ cwe: ["CWE-89"] }),
        a(() => always),
      ),
    ).toEqual({ proof: null, why: "normal use shows the same as the exploit" });
  });

  it("does not take text for a script that ran, and tells the agent what happened", async () => {
    expect(wrongEvidence(["CWE-79"], { type: "text", text: "levi" })).toContain("the script has to run");
    expect(wrongEvidence(["CWE-601"], { type: "dialog" })).toContain('"leaves"');
    expect(wrongEvidence(["CWE-89"], { type: "text", text: "root" })).toBeNull();
    const replies = [
      "no idea",
      script({ exploit: { steps: [{ do: "open", path: "/x" }], evidence: { type: "text", text: "fine" } } }),
      script({ exploit: { steps: [{ do: "open", path: "/no" }], evidence: { type: "dialog" } } }),
      script(),
    ];
    const prompts: string[] = [];
    const agent = a((t) => (prompts.push(t.prompt), replies.shift()!));
    expect((await prove(page(works), xss(), agent)).proof).not.toBeNull();
    expect(prompts[1]).toContain("not in the format asked for");
    expect(prompts[2]).toContain("Your script was not run");
    expect(prompts[3]).toMatch(/did not show its evidence[\s\S]*<untrusted id=/);
    expect(
      await prove(
        page(works),
        xss(),
        a(() => json({ testable: false, why: "no page" })),
      ),
    ).toEqual({ proof: null, why: "no page" });
  });

  it("knows a redirect by the host, not by the address", async () => {
    const steps = [{ do: "open" as const, path: "/go?to={{marker}}" }];
    const word = (p: string) => /levi\w+/.exec(p)?.[0] ?? "";
    expect((await play(page({ left: (p) => [`https://${word(p)}.invalid/`] }), steps, { type: "leaves" })).evidence).toBe(true);
    expect((await play(page({ left: (p) => [`https://share.example/?u=${word(p)}`] }), steps, { type: "leaves" })).evidence).toBe(false);
  });

  it("says what is wrong after a patch", async () => {
    const { proof } = await prove(
      page(works),
      xss(),
      a(() => script()),
    );
    expect(await replay(page({ text: () => "fine" }), proof!)).toBeNull();
    expect(await replay(page(works), proof!)).toContain("the exploit still works");
    expect(await replay(page(), proof!)).toContain("normal use of the page no longer works");
  });

  it("is for findings that show in a page", () => {
    expect(inBrowser(xss())).toBe(true);
    expect(inBrowser(xss({ cwe: ["CWE-327"] }))).toBe(false);
    expect(inBrowser(xss({ packageName: "x" }))).toBe(false);
  });
});

describe("limits", () => {
  it("only this machine, and a command from the repository needs approval", () => {
    for (const url of ["https://example.com", "http://127.0.0.1.evil.example", "http://localhost@evil.example", "http://localhost:3000/x", "http://10.0.0.1"])
      expect(() => Config.parse({ browser: { url } }), url).toThrow("must be http(s)://localhost");
    expect(Config.parse({ browser: { url: "http://localhost:3000" } }).browser.url).toBe("http://localhost:3000");
    expect(untrustedSettings("/x", { browser: { start: ["sh", "-c", "x"] } }, {}).map((s) => s.key)).toEqual(["browser.start"]);
  });

  it("gives the agent no tool that writes, runs or browses", () => {
    const names = toolsFor("browser", { cfg: Config.parse({}) }).map((t) => t.name);
    expect(names).toContain("read_file");
    expect(names.filter((n) => /edit|write|run|rescan|browser/.test(n))).toEqual([]);
  });

  it("lets the browser reach the app and nothing else", () => {
    const flags = confinement("http://localhost:3000");
    expect(flags).toContain("--proxy-bypass-list=<-loopback>;localhost:3000");
    expect(flags).toContain("--proxy-server=http://127.0.0.1:9");
  });

  it("says why it cannot run", async () => {
    expect(await browserUnavailable("/x", Config.parse({}))).toContain("browser.start is not set");
    const root = repo();
    const state = levi(root);
    expect(await validate(root, [], {})).toBe(0);
    saveFindings(state, [xss()]);
    agents({ codex: () => "" });
    expect(await validate(root, [], {})).toBe(1);
    expect(io.err()).toContain("not tried in a browser: browser.start is not set");
    expect(state.ledger().findings[0]!.browser).toBeUndefined();
  });
});
