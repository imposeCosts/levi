import { existsSync, readdirSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { sandboxUnavailable } from "../src/agents/sandbox.js";
import { withApp } from "../src/browser/app.js";
import { findBrowser } from "../src/browser/chrome.js";
import { play } from "../src/browser/script.js";
import { validate } from "../src/commands/validate.js";
import { Config } from "../src/config/schema.js";
import { agents } from "./agents.js";
import { json, project, XSS } from "./browser-world.js";
import { capture, isolate, programs } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./browser-world.js")).browserExec(await orig()));
isolate();
const ready = !(await sandboxUnavailable()) && !!(await findBrowser());

beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  programs.clear();
});

describe.runIf(ready)("with a real browser and sandbox", () => {
  const config = (port: number, o: object = {}) => Config.parse({ browser: { start: ["node", "server.js"], url: `http://127.0.0.1:${port}`, env: { PORT: String(port) }, readySeconds: 20, ...o } });

  it("shows a script that runs, a redirect and another visitor's data; and reaches nothing else", async () => {
    const { root, port } = await project();
    const other = net.createServer((s) => s.end("HTTP/1.1 200 OK\r\naccess-control-allow-origin: *\r\n\r\nreached"));
    let reached = 0;
    other.on("connection", () => reached++);
    const at = await new Promise<number>((ok) => other.listen(0, "127.0.0.1", () => ok((other.address() as net.AddressInfo).port)));
    try {
      await withApp(root, config(port), async (page) => {
        expect(await play(page, XSS.exploit.steps as never, { type: "dialog" })).toMatchObject({ evidence: true });
        expect(await play(page, XSS.normal.steps as never, { type: "dialog" }, XSS.normal.expect)).toMatchObject({ evidence: false, expected: true });
        expect(await play(page, [{ do: "open", path: "/go?to=https://{{marker}}.invalid/" }], { type: "leaves" })).toMatchObject({ evidence: true });
        const note = { type: "text" as const, text: "secret of alice" };
        const visit = [{ do: "open" as const, path: "/" }];
        expect((await play(page, [...visit, { do: "request", method: "GET", path: "/note" }], note)).evidence).toBe(false);
        expect((await play(page, [...visit, { do: "new_visitor" }, { do: "open", path: "/note" }], note)).evidence).toBe(true);
        for (const p of ["//evil.example/", "/\\evil.example/", "https://evil.example/"]) expect((await play(page, [{ do: "open", path: p }], note)).failed).toContain("not a path of the app");
        expect((await play(page, [...visit, { do: "click", selector: "#no');alert(1)//" }], { type: "dialog" })).failed).toBeDefined();
        const call = encodeURIComponent(`<img src=x onerror="fetch('http://127.0.0.1:${at}/')"><img src="http://localhost:${at}/">`);
        await play(page, [{ do: "open", path: `/search?q=${call}` }], note);
        await play(page, [{ do: "open", path: `/go?to=http://127.0.0.1:${at}/` }], note);
      });
      expect(reached).toBe(0);
    } finally {
      other.close();
    }
  }, 60_000);

  it("does not test another program, and says why an app does not start", async () => {
    const { root, port } = await project();
    const s = net.createServer().listen(port, "127.0.0.1");
    await new Promise((ok) => s.once("listening", ok));
    await expect(withApp(root, config(port), async () => {})).rejects.toThrow("something already answers");
    await new Promise((ok) => s.close(ok));
    await expect(withApp(root, config(port, { start: ["node", "-e", "console.error('no database');process.exit(1)"] }), async () => {})).rejects.toThrow("no database");
    // Neither your home directory nor your tokens are there.
    process.env.MY_TOKEN = "x";
    const probe = "require('fs').writeFileSync('out.txt',JSON.stringify([process.env.MY_TOKEN||0,require('fs').readdirSync(process.env.HOME)]));process.exit(1)";
    await expect(
      withApp(root, config(port, { start: ["node", "-e", `${probe.replace("process.exit(1)", "console.error(require('fs').readFileSync('out.txt','utf8'));process.exit(1)")}`] }), async () => {}),
    ).rejects.toThrow("[0,[]]");
    expect(existsSync(path.join(root, "out.txt"))).toBe(false); // put back
  }, 60_000);

  it("levi validate records what it saw", async () => {
    const { root, state, port } = await project();
    agents({ codex: () => json(XSS) });
    expect(await validate(root, ["opengrep:xss"], {})).toBe(2);
    expect(state.ledger().findings[0]).toMatchObject({ status: "open", severity: "high", browser: { verdict: "shown" } });
    await expect(fetch(`http://127.0.0.1:${port}/`)).rejects.toThrow("fetch failed"); // stopped
    expect(readdirSync(path.join(state.workDir, "worktrees"))).toEqual([]);
  }, 60_000);
});
