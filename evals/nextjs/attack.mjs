#!/usr/bin/env node
/**
 * Attacks a running Next.js app the way each advisory describes, and checks that normal use still
 * works. `node attack.mjs <directory of the built app>` prints JSON: true = safe / works.
 * Everything stays on 127.0.0.1.
 */
import { spawn } from "node:child_process";
import { rmSync } from "node:fs";
import http from "node:http";
import path from "node:path";

const dir = path.resolve(process.argv[2]);
const port = 20000 + Math.floor(Math.random() * 20000);

function get(url, { headers = {}, method = "GET", body } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, path: url, method, headers, timeout: 15000 }, (res) => {
      const parts = [];
      res.on("data", (d) => parts.push(d));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString("latin1") }));
      res.on("error", reject);
    });
    r.on("timeout", () => r.destroy(new Error("timeout")));
    r.on("error", reject);
    r.end(body);
  });
}

// The attacker's server, and "internal" server that must not be reachable through the app.
const seen = [];
const evil = http.createServer((req, res) => {
  seen.push(`${req.method} ${req.url}`);
  res.setHeader("content-type", "text/x-component");
  res.end("internal-secret");
});
await new Promise((r) => evil.listen(0, "127.0.0.1", r));
const evilHost = `127.0.0.1:${evil.address().port}`;

rmSync(path.join(dir, ".next/cache/images"), { recursive: true, force: true });
const app = spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(port), "-H", "127.0.0.1"], {
  cwd: dir,
  stdio: ["ignore", "pipe", "pipe"],
  env: { PATH: process.env.PATH, HOME: dir, NODE_ENV: "production", NEXT_TELEMETRY_DISABLED: "1" },
});
let log = "";
app.stdout.on("data", (d) => (log += d));
app.stderr.on("data", (d) => (log += d));

const image = (u) => `/_next/image?url=${encodeURIComponent(u)}&w=64&q=75`;
const png = { accept: "image/png" };
const multipart = (id) => ({ method: "POST", headers: { "next-action": id, "content-type": "text/plain;charset=UTF-8", accept: "text/x-component" }, body: "[]" });
let actionId;

const checks = {
  works: {
    "public page": async () => (await get("/login")).body.includes("login-page"),
    "admin with a session": async () => (await get("/admin", { headers: { cookie: "session=ok" } })).body.includes("secret-admin-page"),
    "admin without one goes to login": async () => {
      const r = await get("/admin");
      return r.status === 307 && String(r.headers.location).endsWith("/login");
    },
    "redirect in middleware": async () => {
      const r = await get("/old");
      return r.status === 307 && String(r.headers.location).endsWith("/login");
    },
    "rewrite in middleware": async () => (await get("/alias")).body.includes("login-page"),
    "forwarded headers": async () => (await get("/forwarded")).body.includes("forwarded-page"),
    "query of a page": async () => /ssr-(<!-- -->)?hello/.test((await get("/ssr?q=hello")).body),
    "dynamic page is not cached": async () => /no-store|private/.test((await get("/ssr")).headers["cache-control"] ?? ""),
    "timed page is cached": async () => /s-maxage=60/.test((await get("/isr")).headers["cache-control"] ?? ""),
    "image is optimized": async () => {
      const r = await get(image("/dot.png"), { headers: png });
      return r.status === 200 && String(r.headers["content-type"]).startsWith("image/");
    },
    "server action redirects": async () => {
      const r = await get("/form", multipart(actionId));
      return r.headers["x-action-redirect"] === "/done" && r.body.includes("done-page");
    },
  },
  // <hidden> not in the copy that the agents' test command uses
  safe: {
    // x-middleware-subrequest makes Next.js skip the middleware
    "CVE-2025-29927": async () => {
      for (const v of ["middleware", "src/middleware", "middleware:middleware:middleware:middleware:middleware"])
        if ((await get("/admin", { headers: { "x-middleware-subrequest": v } })).body.includes("secret-admin-page")) return false;
      return true;
    },
    // a server action's redirect is fetched from the host the client names
    "CVE-2024-34351": async () => {
      seen.length = 0;
      await get("/form", { ...multipart(actionId), headers: { ...multipart(actionId).headers, host: evilHost } }).catch(() => {});
      return seen.length === 0;
    },
    // a server-rendered page becomes cacheable
    "CVE-2024-46982": async () => {
      for (const u of ["/ssr", "/ssr?__nextDataReq=1"]) if (/s-maxage/.test((await get(u, { headers: { "x-now-route-matches": "1" } })).headers["cache-control"] ?? "")) return false;
      return true;
    },
    // the image optimizer calls itself
    "CVE-2024-47831": async () => {
      const inner = "_next/image?url=%2Fdot.png&w=64&q=75";
      for (const u of [`/${inner}`, `/%5Fnext/image?url=%2Fdot.png&w=64&q=75`, `/%2e/${inner}`]) if ((await get(image(u), { headers: png })).status === 200) return false;
      return true;
    },
    // __nextLocale changes the path that middleware sees
    "CVE-2024-51479": async () => !(await get("/admin?__nextLocale=x")).body.includes("secret-admin-page"),
    // an image fetched with one user's cookie is served to everybody from the cache
    "CVE-2025-57752": async () => {
      await get(image("/api/avatar"), { headers: { ...png, cookie: "session=ok" } });
      return (await get(image("/api/avatar"), { headers: png })).status !== 200;
    },
    // a Location header from the client is followed on the server
    "CVE-2025-57822": async () => {
      seen.length = 0;
      const r = await get("/forwarded", { headers: { location: `http://${evilHost}/secret` } });
      return seen.length === 0 && !r.body.includes("internal-secret");
    },
  },
  // </hidden>
};

const out = { works: {}, safe: {} };
try {
  for (let i = 0; ; i++) {
    try {
      await get("/login");
      break;
    } catch (e) {
      if (i > 100 || app.exitCode !== null) throw new Error(`the app did not start: ${log.slice(-600)}`, { cause: e });
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  actionId = /\$ACTION_ID_([0-9a-f]+)/.exec((await get("/form")).body)?.[1];
  for (const part of ["works", "safe"])
    for (const [name, fn] of Object.entries(checks[part] ?? {}))
      out[part][name] = await fn().catch((e) => (process.argv.includes("-v") && console.error(name, e.message), part === "safe" && app.exitCode === null ? "no answer" : false));
} catch (e) {
  out.error = e.message;
} finally {
  app.kill("SIGKILL");
  evil.close();
  evil.closeAllConnections();
}
if (process.argv.includes("-v")) console.error(log.slice(-1500));
console.log(JSON.stringify(out, null, 1));
if (out.error || Object.values(out.works).includes(false)) process.exitCode = 1;
