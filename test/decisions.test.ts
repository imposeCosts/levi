import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { auroc, bootstrap, brier } from "../evals/decisions/stats.js";
import { decisionSettings, decisionStatus, estimate, resetDecisions, validDecisionUrl } from "../src/decisions/client.js";
import { CODE_VULNERABLE, codeState } from "../src/decisions/questions.js";
import { log } from "../src/util/log.js";

let server: Server;
let url = "";
let reply: { status: number; body: string };
let modalities: string[] | undefined;
const seen: Array<{ url: string; body: string }> = [];

beforeAll(async () => {
  server = createServer(
    (req, res) =>
      void (async () => {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        seen.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString() });
        if (req.url === "/v1/models") res.end(JSON.stringify({ data: [{ id: "/models/d1-2B-Q4_K_M.gguf", ...(modalities ? { architecture: { output_modalities: modalities } } : {}) }] }));
        else res.writeHead(reply.status).end(reply.body);
      })(),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

const savedXdg = process.env.XDG_CONFIG_HOME;
let home: string;
function use(decisions: unknown) {
  mkdirSync(path.join(home, "levi"), { recursive: true });
  writeFileSync(path.join(home, "levi", "config.yaml"), JSON.stringify({ decisions }));
  resetDecisions();
}
beforeEach(() => {
  home = mkdtempSync(path.join(os.tmpdir(), "levi-decisions-"));
  process.env.XDG_CONFIG_HOME = home;
  reply = { status: 200, body: JSON.stringify({ answers: { q: { type: "noul", noul: 0.72 } } }) };
  modalities = ["decisions"];
  seen.length = 0;
  resetDecisions();
});
afterEach(() => {
  if (savedXdg === undefined) delete process.env.XDG_CONFIG_HOME;
  else process.env.XDG_CONFIG_HOME = savedXdg;
  rmSync(home, { recursive: true, force: true });
  resetDecisions();
  vi.restoreAllMocks();
});

const ask = () => estimate(CODE_VULNERABLE, codeState("a.js", "eval(req.query.x)"));

describe("decision model client", () => {
  it("asks nothing when it is off, which is the default", async () => {
    expect(await ask()).toBeNull();
    use({ url });
    expect(await ask()).toBeNull();
    expect(seen).toEqual([]);
  });

  it("returns the probability with the model, the question and a hash of what was read", async () => {
    use({ enabled: true, url });
    expect(await ask()).toEqual({ p: 0.72, model: "d1-2B-Q4_K_M", question: "code-vulnerable@1", input: expect.stringMatching(/^[0-9a-f]{16}$/) });
    const sent = JSON.parse(seen.at(-1)!.body);
    expect(sent.state).toContain("eval(req.query.x)");
    expect(JSON.stringify(sent.questions)).not.toContain("req.query");
  });

  it.each([
    ["a server error", { status: 500, body: "" }],
    ["a model that makes no decisions", { status: 501, body: "" }],
    ["text that is no JSON", { status: 200, body: "yes" }],
    ["a number that is no probability", { status: 200, body: JSON.stringify({ answers: { q: { noul: 7 } } }) }],
  ])("gives up for the run after %s, with one warning", async (_, r) => {
    use({ enabled: true, url });
    const warn = vi.spyOn(log, "warn").mockImplementation(() => {});
    reply = r;
    expect(await ask()).toBeNull();
    const n = seen.length;
    expect(await ask()).toBeNull();
    expect(seen.length).toBe(n);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("goes on after a question that the server refused", async () => {
    use({ enabled: true, url });
    reply = { status: 400, body: "too long" };
    expect(await ask()).toBeNull();
    reply = { status: 200, body: JSON.stringify({ answers: { q: { noul: 0.1 } } }) };
    expect((await ask())?.p).toBe(0.1);
  });

  it("sends no code to a model that only writes text", async () => {
    use({ enabled: true, url });
    modalities = ["text"];
    vi.spyOn(log, "warn").mockImplementation(() => {});
    expect(await ask()).toBeNull();
    expect(seen.map((s) => s.url)).toEqual(["/v1/models"]);
  });

  it("only takes addresses of this machine", () => {
    expect(validDecisionUrl("http://127.0.0.1:8031/v1/")).toBe("http://127.0.0.1:8031");
    expect(validDecisionUrl("http://[::1]:8031")).toBe("http://[::1]:8031");
    for (const bad of ["http://example.com", "https://example.com", "http://127.0.0.1.example.com", "http://10.0.0.1:8031", "file:///etc/passwd", "http://u:p@127.0.0.1"])
      expect(() => validDecisionUrl(bad)).toThrow();
    vi.spyOn(log, "warn").mockImplementation(() => {});
    use({ enabled: true, url: "http://example.com" });
    expect(decisionSettings()).toBeNull();
  });
});

describe("what levi doctor says", () => {
  it("tells off, ready, wrong model and unreachable apart", async () => {
    expect((await decisionStatus()).detail).toMatch(/^off/);
    use({ enabled: true, url });
    expect(await decisionStatus()).toEqual({ ok: true, detail: `d1-2B-Q4_K_M at ${url}` });
    modalities = ["text"];
    expect((await decisionStatus()).detail).toContain("not a decision model");
    use({ enabled: true, url: "http://127.0.0.1:1" });
    expect(await decisionStatus()).toMatchObject({ ok: false, detail: expect.stringContaining("run without estimates") });
    use({ enabled: true, url: "http://example.com" });
    expect((await decisionStatus()).detail).toContain("must be an address of this machine");
  });
});

describe("eval statistics", () => {
  const s = [
    { id: "a", yes: 0.9, no: 0.1 },
    { id: "b", yes: 0.4, no: 0.4 },
  ];
  it("scores ranking and distance", () => {
    expect(auroc(s)).toBe(0.875);
    expect(brier(s)).toBeCloseTo((0.01 + 0.01 + 0.36 + 0.16) / 4);
    const [lo, hi] = bootstrap(s, auroc);
    expect(lo).toBeLessThanOrEqual(hi);
    expect(bootstrap(s, auroc)).toEqual([lo, hi]);
  });
});
