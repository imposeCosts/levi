#!/usr/bin/env node
/**
 * A relay on 127.0.0.1 between the tools and one model server: one request at a time, in the order
 * they come, so that a small server is not overloaded and both tools get the same service. While the
 * server is away or has no model, a request waits (up to 20 minutes) instead of failing.
 *   MODEL_URL=http://host:port node one-at-a-time.mjs <port>     writes one line per request to stdout
 */
import http from "node:http";

const upstream = new URL(process.env.MODEL_URL ?? "");
const WAIT = 20 * 60_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let last = Promise.resolve();

function forward(req, body) {
  return new Promise((resolve, reject) => {
    const up = http.request(
      { host: upstream.hostname, port: upstream.port || 80, method: req.method, path: req.url, headers: { ...req.headers, host: upstream.host, "content-length": body.length } },
      resolve,
    );
    up.on("error", reject);
    up.end(body);
  });
}
const text = async (r) => {
  const parts = [];
  for await (const c of r) parts.push(c);
  return Buffer.concat(parts);
};

async function serve(req, res, body) {
  const t0 = Date.now();
  let waited = false;
  for (;;) {
    if (res.destroyed) return;
    let early;
    try {
      const r = await forward(req, body);
      early = r.statusCode === 400 || r.statusCode === 503 ? await text(r) : null;
      if (!early || !/no model loaded/i.test(early.toString())) {
        res.writeHead(r.statusCode, r.headers);
        if (early) res.end(early);
        else {
          res.on("close", () => r.destroy());
          await new Promise((done) => (r.on("end", done), r.on("close", done), r.on("error", () => (res.destroy(), done())), r.pipe(res)));
        }
        console.log(JSON.stringify({ at: new Date().toISOString(), path: req.url, status: r.statusCode, bytesIn: body.length, ms: Date.now() - t0, waited, whole: early ? true : r.complete }));
        return;
      }
    } catch (e) {
      early = Buffer.from(String(e.code ?? e.message));
    }
    if (Date.now() - t0 > WAIT) {
      if (!res.headersSent) res.writeHead(503, { "content-type": "application/json" });
      return res.end('{"error":{"message":"No model loaded"}}');
    }
    if (!waited) console.log(JSON.stringify({ at: new Date().toISOString(), waiting: early.toString().slice(0, 80) }));
    waited = true;
    await sleep(10_000);
  }
}

http
  .createServer(
    (req, res) =>
      void (async () => {
        const body = await text(req).catch(() => null);
        if (body) last = last.then(() => serve(req, res, body)).catch((e) => res.destroy(e));
      })(),
  )
  .listen(Number(process.argv[2]), "127.0.0.1");
