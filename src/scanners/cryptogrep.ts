import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { Config, Finding } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { writeFileNoFollow } from "../util/paths.js";
import { run, which } from "../util/exec.js";
import { copyVisibleTree } from "../util/gitignore.js";
import { parseSarif } from "./normalize.js";

interface CryptoUse {
  uri: string;
  text: string;
  policies?: Array<{ policy: string; status: string; rules?: Array<{ id: string; message?: string }> }>;
}

/** One result per broken rule, so levi's SARIF reader can do the rest. */
function toSarif(uses: CryptoUse[]) {
  const results = uses.flatMap((u) => {
    const [, uri = u.uri, line] = /^(.*?)#L(\d+)/.exec(u.uri) ?? [];
    return (u.policies ?? [])
      .filter((p) => p.status === "violation")
      .flatMap((p) =>
        (p.rules ?? []).map((rule) => ({
          ruleId: `${p.policy}/${rule.id}`,
          level: "error",
          message: { text: `${u.text}: ${rule.message ?? rule.id}` },
          locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: Number(line ?? 1) } } }],
        })),
      );
  });
  return { runs: [{ results }] };
}

/**
 * Trail of Bits' cryptogrep (opt-in). Without a policy every use of cryptography would be a
 * "finding", so it only writes an inventory (CycloneDX CBOM); with policies, what breaks them
 * goes into the ledger.
 */
export async function runCryptogrep(root: string, cfg: Config, out: string): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const fail = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await which("cryptogrep"))) return fail("cryptogrep not on PATH (uv tool install git+https://github.com/trailofbits/cryptogrep)");

  // It knows nothing of .gitignore: give it a copy without ignored files.
  let dir = root;
  if (cfg.scanners.respectGitignore) {
    dir = path.join(out, "crypto-tree");
    mkdirSync(dir);
    copyVisibleTree(root, dir);
  }
  const policies = cfg.scanners.cryptogrep.policies.map((p) => path.resolve(root, p));
  const missing = policies.find((p) => !existsSync(p));
  if (missing) return fail(`cryptogrep policy not found: ${missing}`);

  // --no-cache: by default it writes cryptogrep.db into the directory it scans.
  const scan = (args: string[]) =>
    run("cryptogrep", ["scan", "--no-cache", ...cfg.scanners.exclude.flatMap((e) => ["--exclude", e]), ...args, "."], { cwd: dir, timeoutMs: 10 * 60_000 });
  const json = (text: string) => {
    try {
      return JSON.parse(text.slice(text.indexOf("{")));
    } catch {
      return null;
    }
  };

  const inventory = await scan(["--format", "cbom"]);
  if (!json(inventory.stdout)) return fail(`cryptogrep gave no CBOM (exit ${inventory.exitCode}): ${inventory.stderr.slice(-300)}`);
  const reports = new ProjectState(root).ensureReports();
  // Locations relative to the project, not to this machine or the temporary copy.
  writeFileNoFollow(path.join(reports, "crypto-inventory.cbom.json"), inventory.stdout.replaceAll(`${pathToFileURL(dir).href}/`, ""));
  if (policies.length === 0) return { findings: [], tools: [] };

  // JSON, not SARIF: cryptogrep 1.0 has no SARIF output.
  const r = await scan(["--only", "violations", ...policies.flatMap((p) => ["--policy", p])]);
  let uses: CryptoUse[];
  try {
    uses = JSON.parse(r.stdout.slice(r.stdout.indexOf("[")));
  } catch {
    return fail(`cryptogrep gave no JSON (exit ${r.exitCode}): ${r.stderr.slice(-300)}`);
  }
  const findings = parseSarif(toSarif(uses), dir, "cryptogrep").map((f) => ({ ...f, owaspTop10: ["A04"], asvs: ["V11"], cwe: ["CWE-327"] }));
  return { findings, tools: ["cryptogrep"] };
}
