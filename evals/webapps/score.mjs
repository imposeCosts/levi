#!/usr/bin/env node
/**
 * node score.mjs            every run in $WEBAPPS/res: found, false alarms and minutes for each setup and application
 * node score.mjs --check    does every place in key.mjs exist
 * node score.mjs <run id>   one run: what was missed, and the findings that match no item, for a person to read
 * Found = an open finding at an item's place with one of its CWEs. In books-ok the `safe` items are repaired, so a hit is a false alarm.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { KEY } from "./key.mjs";

const w = process.env.WEBAPPS ?? path.join(import.meta.dirname, "../.cache/webapps");
const lines = (app, file) => readFileSync(path.join(w, "base", app, file), "utf8").split("\n");

function place(app, [file, from, to, slack = 3]) {
  const l = lines(app, file);
  if (!from) return { file, a: 0, b: Infinity };
  const a = l.findIndex((x) => from.test(x));
  const b = l.findIndex((x, i) => i >= a && to.test(x));
  return { file, a: a < 0 ? NaN : a + 1 - Math.max(slack, 0), b: b < 0 ? l.length : b + 1 + slack };
}

function score(id) {
  const [, app, setup, round] = /^(.+?)\.(.+)\.(\d+)$/.exec(id);
  const dir = path.join(w, "res", id);
  if (!existsSync(path.join(dir, "end"))) return null;
  const d = JSON.parse(readFileSync(path.join(dir, "report.json"), "utf8"));
  const all = (Array.isArray(d) ? d : d.findings).filter((f) => f.file && !f.packageName);
  const open = all.filter((f) => !["false_positive", "fixed", "suppressed"].includes(f.status));
  const cwe = (f) => (JSON.stringify([f.cwe, f.category]).match(/CWE-\d+/g) ?? []).map((c) => Number(c.slice(4)));
  const used = new Set();
  const items = KEY[app].map((k) => {
    const at = k.at.map((p) => place(app, p));
    const match = (f) => cwe(f).some((c) => k.cwe.includes(c)) && at.some((p) => p.file === f.file && (f.line ?? 0) >= p.a && (f.line ?? 0) <= p.b);
    const hits = open.filter(match);
    hits.forEach((f) => used.add(f));
    return { ...k, hits: hits.length, rejected: hits.length ? 0 : all.filter(match).length, repaired: app === "books-ok" && k.safe };
  });
  const bugs = items.filter((i) => !i.repaired);
  const log = readFileSync(path.join(dir, "scan.log"), "utf8");
  const time = (f) => Number(readFileSync(path.join(dir, f), "utf8"));
  return {
    app,
    setup,
    round,
    minutes: Math.round((time("end") - time("start")) / 6) / 10,
    found: bugs.filter((i) => i.hits).length,
    of: bugs.length,
    missing: bugs.filter((i) => i.missing && i.hits).length,
    ofMissing: bugs.filter((i) => i.missing).length,
    falseAlarms: items.filter((i) => i.repaired && i.hits).map((i) => i.id),
    open: open.length,
    other: open.filter((f) => !used.has(f)).map((f) => ({ file: f.file, line: f.line, cwe: f.cwe, title: f.title, tool: f.tool, status: f.status })),
    rejected: bugs.filter((i) => i.rejected).map((i) => i.id),
    missed: bugs.filter((i) => !i.hits).map((i) => i.id),
    unread: /not read yet/.test(log.match(/^.*agents read .*$/gm)?.at(-1) ?? "not read yet"),
    added: [...log.matchAll(/pass \d added (\d+)/g)].map((m) => Number(m[1])),
  };
}

const arg = process.argv[2];
if (arg === "--check") {
  let bad = 0;
  for (const [app, items] of Object.entries(KEY))
    for (const k of items)
      for (const p of k.at) {
        const x = place(app, p);
        if (Number.isNaN(x.a)) {
          bad++;
          console.log(`${app} ${k.id}: no ${p[1]} in ${p[0]}`);
        }
        if (process.argv[3] && p[1]) console.log(app, k.id, x.file, x.a, x.b);
      }
  console.log(
    bad
      ? `${bad} places missing`
      : `key fits: ${Object.entries(KEY)
          .map(([a, i]) => `${a} ${i.length}`)
          .join(", ")}`,
  );
  process.exit(bad ? 1 : 0);
}
if (arg) console.log(JSON.stringify(score(arg), null, 1));
else {
  const runs = readdirSync(path.join(w, "res"))
    .filter((x) => /\.\d+$/.test(x))
    .map(score)
    .filter(Boolean);
  const list = (r, f) => r.map(f).join(" ");
  for (const app of Object.keys(KEY))
    for (const setup of [...new Set(runs.map((r) => r.setup))].sort((a, b) => a.localeCompare(b))) {
      const r = runs.filter((x) => x.app === app && x.setup === setup).sort((a, b) => a.round - b.round);
      if (!r.length) continue;
      console.log(
        `${app.padEnd(9)} ${setup.padEnd(9)} found ${list(r, (x) => x.found)} of ${r[0].of} | missing protections ${list(r, (x) => x.missing)} of ${r[0].ofMissing} | false alarms ${list(r, (x) => (app === "books-ok" ? x.falseAlarms.length : "-"))} | open ${list(r, (x) => x.open)} | other ${list(r, (x) => x.other.length)} | min ${list(r, (x) => x.minutes)}${r.some((x) => x.unread) ? " | UNREAD FILES" : ""}`,
      );
    }
}
