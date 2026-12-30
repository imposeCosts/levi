#!/usr/bin/env node
/**
 * node score.mjs <run id>: compares evals/.cache/dvwa/res/<id>/report.json with key.json.
 * Found = an open finding in one of the item's files with a CWE of the item.
 * 0security names a category, not a CWE: categories.json is its own CWE table (v0.49.0), turned around.
 * A finding in the right file
 * with another CWE is listed under `read` for a person. `safe` lists findings in the authors' safe files.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const here = import.meta.dirname;
const dir = path.join(here, "../.cache/dvwa/res", process.argv[2] ?? "");
const key = JSON.parse(readFileSync(path.join(here, "key.json"), "utf8"));
const d = JSON.parse(readFileSync(path.join(dir, "report.json"), "utf8"));
const categories = JSON.parse(readFileSync(path.join(here, "categories.json"), "utf8"));
const cwes = (...x) => [
  ...new Set(
    JSON.stringify(x)
      .match(/CWE-?\d+/gi)
      ?.map((c) => Number(/\d+/.exec(c)[0])) ?? [],
  ),
];
const all = (Array.isArray(d) ? d : (d.findings ?? [])).map((f) => ({
  file: (f.file ?? f.path ?? f.location?.file ?? f.location?.path ?? "").replace(/^.*?\/app\//, "").replace(/^\.\//, ""),
  line: f.line ?? f.startLine ?? f.location?.line ?? f.location?.startLine,
  title: f.title ?? f.message ?? f.rule_id,
  severity: f.severity,
  status: f.status,
  tool: f.tool,
  category: f.category,
  cwe: [...new Set([...cwes(f.cwe, f.cwes, f.category, f.cweId, f.tags), ...(categories[f.category] ?? [])])],
}));
const open = all.filter((f) => !["false_positive", "false-positive", "fixed", "rejected", "suppressed"].includes(f.status));
const at = (f, files) => files.includes(f.file);
const items = key.map((k) => {
  const here_ = open.filter((f) => at(f, k.files));
  const hit = here_.filter((f) => f.cwe.some((c) => k.cwe.includes(c)));
  return { id: k.id, what: k.what, found: hit.length > 0, by: [...new Set(hit.map((f) => f.tool ?? "agent"))], read: hit.length ? [] : here_ };
});
const n = (s) => items.filter((i) => i.found && (!s || i.id.endsWith(s))).length;
const of = (s) => items.filter((i) => i.id.endsWith(s)).length;
const time = ["start", "end"].map((f) => path.join(dir, f));
const out = {
  run: process.argv[2],
  minutes: time.every(existsSync) ? Math.round((readFileSync(time[1]) - readFileSync(time[0])) / 6) / 10 : null,
  coverage: d.coverage?.statement,
  reported: all.length,
  open: open.length,
  found: `${n()}/${items.length}`,
  low: `${n("-low")}/${of("-low")}`,
  medium: `${n("-medium")}/${of("-medium")}`,
  high: `${n("-high")}/${of("-high")}`,
  safe: open.filter((f) => /impossible/.test(f.file)),
  missed: items.filter((i) => !i.found).map((i) => i.id),
  read: items.filter((i) => i.read.length).map((i) => ({ id: i.id, findings: i.read })),
  other: open.filter((f) => !/impossible/.test(f.file) && !key.some((k) => at(f, k.files))),
  items,
};
writeFileSync(path.join(dir, "score.json"), JSON.stringify(out, null, 1));
console.log(JSON.stringify({ ...out, safe: out.safe.length, read: out.read.map((r) => r.id), other: out.other.length, items: undefined }, null, 1));
