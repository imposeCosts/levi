import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { Config } from "../src/config/schema.js";
import { mergeScan } from "../src/triage/ledger.js";
import { userConfigDir } from "../src/config/user.js";
import { finding, isolate, levi, repo, write } from "./support.js";

isolate();

const estimate = { p: 0.7, model: "d1", question: "finding-real-1", input: "abc" };

it("loads settings and findings of features that are gone", () => {
  const root = repo();
  const state = levi(root);
  write(userConfigDir(), { "config.yaml": "decisions: {enabled: true, url: 'http://127.0.0.1:8031', order: true}\n" });
  write(root, { ".levi/config.yaml": "scanners: {trivy: false, cryptogrep: {enabled: true, policies: [../p.json]}}\n" });
  expect(state.config().scanners.trivy).toBe(false);
  const old = { ...finding({ fix: { branch: "levi/fix-1" } }), estimate };
  Object.assign(old.fix!, { estimate });
  state.saveLedger({ version: 1, updatedAt: "", findings: [old] });
  expect(readFileSync(state.ledgerFile, "utf8")).toContain("finding-real-1");
  const ledger = state.ledger();
  expect(ledger.findings[0]!.fix).toEqual({ branch: "levi/fix-1" });
  state.saveLedger(ledger);
  expect(readFileSync(state.ledgerFile, "utf8")).not.toContain("finding-real-1");
});

it("does not leave findings open that no scanner can close", async () => {
  const of = (tool: string, o = {}) => finding({ fingerprint: `${tool}:${JSON.stringify(o)}`, tool, ...o });
  const ledger = { version: 1 as const, updatedAt: "", findings: [of("cryptogrep"), of("cryptogrep", { status: "fixed" }), of("opengrep")] };
  await mergeScan(ledger, [], { cfg: Config.parse({}), project: null, suppressions: { version: 1, suppressions: [] }, root: repo(), completeTools: [] });
  expect(ledger.findings.map((f) => f.status)).toEqual(["accepted", "fixed", "open"]);
  expect(ledger.findings[0]!.note).toContain("not fixed");
});
