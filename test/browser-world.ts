import net from "node:net";
import type { LedgerEntry } from "../src/config/schema.js";
import type { ProjectState } from "../src/config/state.js";
import { trustValue } from "../src/config/user.js";
import type * as Exec from "../src/util/exec.js";
import { fakeExec, finding, levi, repo, saveFindings } from "./support.js";

/** The real sandbox and browser where this machine has them; scanners stay scripted. */
export function browserExec(real: typeof Exec): typeof Exec {
  const fake = fakeExec(real);
  const REAL = new Set(["bwrap", "google-chrome", "google-chrome-stable", "chromium"]);
  const isReal = (c: string) => REAL.has(c.split("/").at(-1)!);
  return {
    ...fake,
    which: (c) => (isReal(c) ? real.which(c) : fake.which(c)),
    run: (c, a, o) => (isReal(c) ? real.run(c, a, o) : fake.run(c, a, o)),
    open: (c, a, o) => (isReal(c) ? real.open(c, a, o) : fake.open(c, a, o)),
  };
}

const freePort = () =>
  new Promise<number>((ok) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => ok(port));
    });
  });

export const json = (o: object) => `\`\`\`json\n${JSON.stringify(o)}\n\`\`\``;
export const XSS = {
  testable: true,
  exploit: { steps: [{ do: "open", path: "/search?q=%3Cimg%20src=x%20onerror=%22alert('{{marker}}')%22%3E" }], evidence: { type: "dialog" } },
  normal: {
    steps: [
      { do: "open", path: "/" },
      { do: "fill", selector: "input[name=q]", value: "{{marker}}" },
      { do: "click", selector: "button" },
    ],
    expect: "Results for {{marker}}",
  },
};
export const APP = (show: string) => `const http = require("http");
http.createServer((q, s) => {
  const u = new URL(q.url, "http://x");
  const q1 = u.searchParams.get("q") || "";
  if (u.pathname === "/go") return s.writeHead(302, { location: u.searchParams.get("to") }).end();
  if (u.pathname === "/note") return s.end(q.headers.cookie ? "yours" : "secret of alice");
  s.setHeader("content-type", "text/html");
  s.setHeader("set-cookie", "a=1");
  s.end(u.pathname === "/search" ? "<h1>Results for " + ${show} + "</h1>" : '<form action="/search"><input name="q"><button>Go</button></form>');
}).listen(process.env.PORT, "127.0.0.1");
`;
export const VULN = APP("q1");
export const SAFE = APP('q1.replace(/</g, "&lt;")');
export const BROKEN = APP('""');
export const NARROW = APP('q1.replace(/<script>/g, "")');
export const xss = (o: Partial<LedgerEntry> = {}) => finding({ fingerprint: "opengrep:xss1", ruleId: "xss", title: "XSS", file: "server.js", line: 5, cwe: ["CWE-79"], ...o });
const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false };

/** A small web app with a hole, set up for the browser. */
export async function project(server = VULN, attack = "off"): Promise<{ root: string; state: ProjectState; port: number }> {
  const port = await freePort();
  const root = repo({ "server.js": server });
  const start = ["node", "server.js"];
  const state = levi(root, {
    scanners: only,
    fix: { regressionTests: { enabled: false }, review: false, retries: 0, attack },
    browser: { start, url: `http://127.0.0.1:${port}`, env: { PORT: String(port) }, readySeconds: 20 },
  });
  trustValue(root, "browser.start", start);
  saveFindings(state, [xss()]);
  return { root, state, port };
}
