import { describe, expect, it } from "vitest";
import { toSarif } from "../src/ci/github-output.js";
import { Config, LedgerEntry, ProjectFacts, ThreatModel } from "../src/config/schema.js";
import { ledgerReport } from "../src/report/markdown.js";
import { parseTrivyImage } from "../src/scanners/image.js";
import { parseOsvScannerJson, vectorOf } from "../src/scanners/normalize.js";
import { cvssOf, cvssText } from "../src/triage/cvss.js";
import { mergeScan } from "../src/triage/ledger.js";
import { readVote } from "../src/triage/verify.js";
import { baseScore, baseVector, environmentalScore, parseVector } from "../src/util/cvss.js";
import { finding, repo } from "./support.js";

const project = (p: Record<string, unknown>) => ProjectFacts.parse({ name: "x", detectedAt: "", ...p });
const entry = (p: Record<string, unknown>) => LedgerEntry.parse({ ...finding(), cwe: ["CWE-89"], ...p });
const confirmed = (cvss: string | undefined, access?: string) => ({ verification: { verdict: "true_positive", votes: { tp: 1, fp: 0, unsure: 0 }, rationale: "", cvss, access } });
const model = (reach: string, more: Record<string, unknown> = {}) =>
  ThreatModel.parse({
    system: "s",
    context: "c",
    assets: [{ name: "Orders", description: "", sensitivity: "high" }],
    entryPoints: [{ name: "Admin page", description: "", trustBoundary: "", reach, files: ["./src/db.js:3"], ...more }],
    threats: [{ id: "T1", threat: "t", stride: ["denial_of_service"], actor: "insider", surface: ["admin page"], impact: "low", likelihood: "rare", status: "unmitigated" }],
    provenance: { mode: "bootstrap", date: "" },
  });

describe("CVSS 3.1 arithmetic", () => {
  // Scores from the examples and calculator of FIRST; all other combinations were compared with go-cvss once.
  it.each([
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:P", 7.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
  ])("%s is %d", (v, score) => expect(baseScore(parseVector(v)!)).toBe(score));

  it("takes the environment into account", () => {
    const m = parseVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")!;
    expect(environmentalScore(m)).toBe(7.5);
    expect(environmentalScore({ ...m, MAV: "A" })).toBe(6.5);
    expect(environmentalScore({ ...m, CR: "H" })).toBe(9.3);
  });

  it.each(["", "none", "AV:N/AC:L", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])("refuses %j", (v) =>
    expect(parseVector(v)).toBeNull(),
  );
});

describe("where the base comes from", () => {
  const SQLI = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";

  it("takes the verifier's vector for a confirmed finding, with the login it said an attack needs", () => {
    expect(cvssOf(entry(confirmed(SQLI, "none")), null, null)).toMatchObject({ base: 9.1, score: 9.1, source: "verifier" });
    expect(cvssOf(entry(confirmed(SQLI, "login")), null, null)).toMatchObject({ base: 8.1, vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" });
    expect(cvssOf(entry(confirmed(SQLI, "local")), null, null)!.vector).toContain("AV:L");
  });

  it("estimates by CWE while nothing better is known, also when the agent says there is no harm", () => {
    expect(cvssOf(entry({}), null, null)).toMatchObject({ base: 9.8, source: "estimate", why: ["estimated: typical for CWE-89"] });
    expect(cvssOf(entry(confirmed("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")), null, null)).toMatchObject({ source: "estimate" });
    const unsure = entry({ verification: { ...confirmed(SQLI).verification, verdict: "needs_manual_review" } });
    expect(cvssOf(unsure, null, null)!.source).toBe("estimate");
  });

  it("gives none to what CVSS cannot describe", () => {
    expect(cvssOf(entry({ category: "malicious-package", packageName: "x" }), null, null)).toBeUndefined();
    expect(cvssOf(entry({ cwe: ["CWE-1188"] }), null, null)).toBeUndefined();
    expect(cvssOf(entry({ file: undefined, tool: "github/settings" }), null, null)).toBeUndefined();
    expect(cvssOf(entry({ file: ".github/workflows/a.yml" }), null, null)).toBeUndefined();
  });

  it("reads the vector from the verifier's answer, and only a whole one", () => {
    const answer = (cvss: string) => readVote(`VERDICT: TRUE_POSITIVE\nCONFIDENCE: 9\nPRECONDITIONS: none\nACCESS: none\nCVSS: ${cvss}\nRATIONALE: x`, repo());
    expect(answer("`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (9.1)").cvss).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
    expect(answer("AV:N/AC:L/PR:N").cvss).toBeUndefined();
    expect(answer("none").cvss).toBeUndefined();
  });
});

describe("the environment of this project", () => {
  it("lowers what is only reached from inside, and raises it for sensitive data", () => {
    const f = entry(confirmed("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "none"));
    expect(cvssOf(f, project({ exposure: "internal" }), null)).toMatchObject({ base: 7.5, score: 6.5 });
    expect(cvssOf(f, project({ exposure: "internet", dataSensitivity: ["pii"] }), null)).toMatchObject({ base: 7.5, score: 9.3 });
    expect(cvssOf(f, project({ exposure: "local-cli" }), null)!.vector).toContain("MAV:L");
    expect(cvssOf(f, project({ exposure: "unknown" }), null)).toMatchObject({ score: 7.5 });
  });

  it("goes by the entry point that the file belongs to, before the project", () => {
    const c = cvssOf(entry(confirmed("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H")), project({ exposure: "internet" }), model("internal", { reachableAssets: ["orders"] }))!;
    expect(c.vector).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H/CR:H/AR:L/MAV:A");
    expect(c.why.join("; ")).toContain('reached only from inside (entry point "Admin page")');
    expect(cvssOf(entry({}), project({ exposure: "internal" }), model("internet"))!.vector).not.toContain("MAV");
    // Nobody knows who can reach this one: as the project.
    expect(cvssOf(entry({}), project({ exposure: "internal" }), model("unknown"))!.vector).toContain("MAV:A");
    expect(cvssOf(entry({ file: "src/other.js" }), project({ exposure: "internet" }), model("internal"))!.vector).not.toContain("MAV");
  });

  it("does not lower a key in the code because the app is internal", () => {
    expect(cvssOf(entry({ tool: "gitleaks", cwe: [] }), project({ exposure: "internal" }), model("internal"))).toMatchObject({ base: 8.1, vector: expect.not.stringContaining("MAV") });
  });
});

describe("vulnerable packages", () => {
  const V3 = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H";
  const V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";
  const osv = (severity: Array<{ type: string; score: string }>) =>
    parseOsvScannerJson(
      {
        results: [
          {
            source: { path: "package-lock.json" },
            packages: [{ package: { name: "a", version: "1" }, vulnerabilities: [{ id: "GHSA-a", severity }], groups: [{ ids: ["GHSA-a"], max_severity: "8.7" }] }],
          },
        ],
      },
      ".",
    )[0]!;

  it("uses the advisory's vector in this project", () => {
    const f = entry({
      ...osv([
        { type: "CVSS_V4", score: V4 },
        { type: "CVSS_V3", score: V3 },
      ]),
      file: "package-lock.json",
    });
    expect(cvssOf(f, project({ exposure: "internal" }), null)).toMatchObject({ base: 7.2, score: 6.8, source: "advisory" });
  });

  it("passes on a 4.0 score as it is, and takes the worst of several", () => {
    expect(cvssOf(entry(osv([{ type: "CVSS_V4", score: V4 }])), project({ exposure: "internal" }), null)).toMatchObject({ vector: V4, score: 8.7, base: 8.7 });
    expect(vectorOf([V3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"], NaN)!.vector).toContain("PR:N");
    expect(vectorOf(["CVSS:4.0/<script>"], 9)).toBeUndefined();
  });

  it("reads the vectors of an image scan", () => {
    const { findings } = parseTrivyImage(
      {
        Results: [
          {
            Target: "t",
            Type: "debian",
            Vulnerabilities: [{ VulnerabilityID: "CVE-1", PkgName: "p", InstalledVersion: "1", FixedVersion: "2", Severity: "HIGH", CVSS: { nvd: { V3Vector: V3 }, redhat: null } }],
          },
        ],
      },
      "img",
    );
    expect(findings[0]!.publishedCvss).toEqual({ vector: V3 });
  });
});

describe("where it is shown", () => {
  it("is kept in the ledger, follows the threat model, and is in the report and SARIF", async () => {
    const ledger = { version: 1 as const, updatedAt: "", findings: [] as LedgerEntry[] };
    const opts = { cfg: Config.parse({}), suppressions: { version: 1 as const, suppressions: [] }, root: repo(), completeTools: [] };
    const f = finding({ cwe: ["CWE-89"] });
    await mergeScan(ledger, [f], { ...opts, project: project({ exposure: "internet" }) });
    expect(cvssText(ledger.findings[0]!.cvss)).toBe("~9.8");
    await mergeScan(ledger, [f], { ...opts, project: project({ exposure: "internet" }), threatModel: model("internal") });
    expect(cvssText(ledger.findings[0]!.cvss)).toMatch(/^~8\.\d \(base 9\.8\)$/);
    const text = ledgerReport(ledger, "t");
    expect(text).toContain("| ~8.");
    expect(text).toContain("/MAV:A` | estimated: typical for CWE-89; reached only from inside");
    expect(JSON.stringify(toSarif(ledger.findings).sarif)).toContain('"properties":{"cvss":{"vector":"CVSS:3.1/');
  });

  it("leaves the environment out of text that can be public", () => {
    expect(baseVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H/CR:H/MAV:A")).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H");
  });
});
