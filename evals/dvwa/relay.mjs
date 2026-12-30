#!/usr/bin/env node
/**
 * A relay on 127.0.0.1 between the tools and one slow model server: one request at a time, in order.
 * While a streamed answer has not begun it sends keep-alive comments, because 0security gives up after
 * 120 s without a byte. While the server is away or has no model, requests wait (WAIT_MIN minutes).
 *   MODEL_URL=http://host:port node relay.mjs <port>     one line per request on stdout
 */
import http from "node:http";

const upstream = new URL(process.env.MODEL_URL ?? "");
const WAIT = Number(process.env.WAIT_MIN ?? 30) * 60_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const text = async (s) => {
  const parts = [];
  for await (const c of s) parts.push(c);
  return Buffer.concat(parts);
};
const forward = (req, body, res) =>
  new Promise((resolve, reject) => {
    const up = http.request(
      { host: upstream.hostname, port: upstream.port || 80, method: req.method, path: req.url, headers: { ...req.headers, host: upstream.host, "content-length": body.length } },
      resolve,
    );
    up.on("error", reject);
    res.on("close", () => up.destroy());
    up.end(body);
  });

async function serve(req, res, body, arrived) {
  const t0 = Date.now();
  let waited = false;
  while (!res.destroyed) {
    let why;
    try {
      const r = await forward(req, body, res);
      const early = r.statusCode >= 400 ? await text(r) : null;
      if (!early || !/no model loaded/i.test(early.toString())) {
        const log = { at: new Date().toISOString(), path: req.url, status: r.statusCode, bytesIn: body.length, queuedMs: t0 - arrived, ms: 0, waited };
        if (early && res.headersSent) res.destroy();
        else if (early) res.writeHead(r.statusCode, r.headers).end(early);
        else {
          if (!res.headersSent) res.writeHead(r.statusCode, r.headers);
          await new Promise((done) => (r.on("end", done), r.on("close", done), r.on("error", () => (res.destroy(), done())), r.once("data", () => res.stopKeepAlive()), r.pipe(res)));
        }
        console.log(JSON.stringify({ ...log, ms: Date.now() - t0, whole: early ? true : r.complete }));
        return;
      }
      why = "no model loaded";
    } catch (e) {
      why = String(e.code ?? e.message);
    }
    if (Date.now() - t0 > WAIT) return res.headersSent ? res.destroy() : res.writeHead(503, { "content-type": "application/json" }).end('{"error":{"message":"No model loaded"}}');
    if (!waited) console.log(JSON.stringify({ at: new Date().toISOString(), waiting: why }));
    waited = true;
    await sleep(10_000);
  }
}

let last = Promise.resolve();
async function accept(req, res) {
  const arrived = Date.now();
  const body = await text(req).catch(() => null);
  if (!body) return;
  let timer;
  res.stopKeepAlive = () => clearInterval(timer);
  res.on("close", res.stopKeepAlive);
  if (/"stream"\s*:\s*true/.test(body.toString()))
    timer = setInterval(() => {
      if (!res.headersSent) res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write(": waiting\n\n");
    }, 15_000);
  last = last.then(() => serve(req, res, body, arrived)).catch(() => res.destroy());
}

http.createServer((req, res) => void accept(req, res).catch(() => res.destroy())).listen(Number(process.argv[2]), "127.0.0.1");
