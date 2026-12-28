import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Config } from "../src/config/schema.js";
import { runCryptogrep } from "../src/scanners/cryptogrep.js";

/** Answers like cryptogrep's CBOM and JSON output, for the directory it is run in. */
const FAKE = `#!/usr/bin/env node
const uri = require("url").pathToFileURL(process.cwd() + "/key.py").href;
const cbom = process.argv.includes("cbom");
console.log(JSON.stringify(cbom
  ? { components: [{ evidence: { occurrences: [{ location: uri }] } }] }
  : [{ uri: uri + "#L1", text: "TripleDES", policies: [{ policy: "legacy", status: "violation", rules: [{ id: "TDEA" }] }] }]));
`;

describe("cryptogrep", () => {
  it("writes a relative inventory, and findings only with a policy", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-crypto-"));
    const [bin, root, out] = ["bin", "root", "out"].map((d) => path.join(tmp, d)) as [string, string, string];
    for (const d of [bin, root, out]) mkdirSync(d);
    writeFileSync(path.join(bin, "cryptogrep"), FAKE);
    chmodSync(path.join(bin, "cryptogrep"), 0o755);
    execFileSync("git", ["init", "-q"], { cwd: root });
    writeFileSync(path.join(root, "key.py"), "x\n");
    writeFileSync(path.join(root, "policy.json"), "{}");
    const PATH = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${PATH}`;
    try {
      const plain = await runCryptogrep(root, Config.parse({ scanners: { cryptogrep: { enabled: true } } }), out);
      expect(plain).toEqual({ findings: [], tools: [] });
      expect(readFileSync(path.join(root, ".levi/private/reports/crypto-inventory.cbom.json"), "utf8")).toContain('"location":"key.py"');

      const out2 = mkdtempSync(path.join(tmp, "out-"));
      const checked = await runCryptogrep(root, Config.parse({ scanners: { cryptogrep: { enabled: true, policies: ["policy.json"] } } }), out2);
      expect(checked.findings.map((f) => [f.ruleId, f.file, f.severity])).toEqual([["legacy/TDEA", "key.py", "high"]]);
    } finally {
      process.env.PATH = PATH;
    }
  });
});
