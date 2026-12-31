import { describe, expect, it } from "vitest";
import { dedupe, fingerprint, normalizeRuleId, normalizeSeverity, parseOsvScannerJson, parseSarif } from "../src/scanners/normalize.js";
import { mapOwasp, normalizeTop10 } from "../src/owasp/mapping.js";
import { vulnerableCandidates, pickFixVersion, compareVersions } from "../src/deps/candidates.js";

const sarif = (results: unknown[], rules: unknown[] = [], name = "Semgrep OSS") => ({
  runs: [{ tool: { driver: { name, rules } }, results }],
});

describe("SARIF normalisation", () => {
  it("maps rule tags to CWE, OWASP Top 10:2025 and ASVS chapters", () => {
    const [f] = parseSarif(
      sarif(
        [
          {
            ruleId: "js.sqli",
            level: "error",
            message: { text: "SQL injection" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "src/db.ts" }, region: { startLine: 10, snippet: { text: "db.query(`select ${x}`)" } } } }],
          },
        ],
        [{ id: "js.sqli", shortDescription: { text: "SQLi" }, properties: { tags: ["CWE-89: Improper Neutralization", "OWASP-A03:2021 - Injection"] } }],
      ),
      "/repo",
      "semgrep",
    );
    expect(f!.severity).toBe("high");
    expect(f!.cwe).toEqual(["CWE-89"]);
    expect(f!.owaspTop10).toEqual(["A05"]); // 2021 A03 Injection -> 2025 A05
    expect(f!.asvs).toContain("V1");
    expect(f!.file).toBe("src/db.ts");
  });

  it("never keeps secret material from gitleaks", () => {
    const [f] = parseSarif(
      sarif(
        [
          {
            ruleId: "aws-access-token",
            message: { text: "AKIAABCDEFGHIJKLMNOP found" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "cfg.env" }, region: { startLine: 3, snippet: { text: "AKIAABCDEFGHIJKLMNOP" } } } }],
          },
        ],
        [],
        "gitleaks",
      ),
      "/repo",
      "gitleaks",
    );
    expect(f!.message).not.toMatch(/AKIA/);
    expect(f!.severity).toBe("high");
    expect(f!.owaspTop10).toContain("A04");
  });

  it("strips the rule-file path semgrep prefixes onto local rule ids", () => {
    expect(normalizeRuleId("home.me.dev.levi.rules.levi.js.sql-string-building")).toBe("levi.js.sql-string-building");
    expect(normalizeRuleId("javascript.lang.security.audit.x")).toBe("javascript.lang.security.audit.x");
    const [f] = parseSarif(
      sarif(
        [
          {
            ruleId: "opt.app.rules.levi.js.eval-dynamic",
            message: { text: "Dynamic code evaluation with a non-literal argument. Remove eval." },
            locations: [{ physicalLocation: { artifactLocation: { uri: "a.js" }, region: { startLine: 1 } } }],
          },
        ],
        [{ id: "opt.app.rules.levi.js.eval-dynamic", shortDescription: { text: "Semgrep Finding: opt.app.rules.levi.js.eval-dynamic" } }],
      ),
      "/repo",
      "semgrep",
    );
    expect(f!.ruleId).toBe("levi.js.eval-dynamic");
    expect(f!.title).toBe("Dynamic code evaluation with a non-literal argument.");
  });

  it("fingerprints survive line shifts when the snippet is unchanged", () => {
    const a = fingerprint({ tool: "semgrep", ruleId: "r", file: "a.ts", snippet: "eval(x)", line: 10 });
    const b = fingerprint({ tool: "semgrep", ruleId: "r", file: "a.ts", snippet: "  eval(x)  ", line: 42 });
    expect(a).toBe(b);
  });

  it("normalises scanner severity vocabularies and scores", () => {
    expect(normalizeSeverity("moderate")).toBe("medium");
    expect(normalizeSeverity("note")).toBe("low");
    expect(normalizeSeverity("9.8")).toBe("critical");
    expect(normalizeSeverity(7.5)).toBe("high");
  });

  describe("dedupe", () => {
    const base = { ruleId: "r", category: "CWE-89", title: "t", message: "", fixedVersions: [], cwe: [], owaspTop10: [], asvs: [], absorbed: [], file: "f.ts" };
    const f = (fingerprint: string, tool: string, line: number, severity: "high" | "medium" = "high", ruleId = "r") =>
      ({ ...base, fingerprint, tool, line, ruleId, severity, scannerSeverity: severity }) as const;
    const fps = (xs: ReturnType<typeof dedupe>) => xs.map((x) => x.fingerprint).sort();

    it("keeps one scanner's findings on different lines apart, however close", () => {
      expect(fps(dedupe([f("a", "opengrep", 4), f("b", "opengrep", 9), f("c", "opengrep", 5, "high", "other-rule")]))).toEqual(["a", "b", "c"]);
    });

    it("merges one scanner's reports of the same category on the same line (overlapping rule packs)", () => {
      const out = dedupe([f("a", "opengrep", 4, "medium", "pack1.sqli"), f("b", "opengrep", 4, "high", "pack2.sqli")]);
      expect(fps(out)).toEqual(["b"]);
      expect(out[0]!.absorbed).toEqual(["a"]);
    });

    it("keeps the report of the pack named first, with the highest severity", () => {
      const a = { ...f("a", "opengrep", 4, "medium", "py.audit.x.x"), rulePack: "p/default" };
      const b = { ...f("b", "opengrep", 4, "high", "py.audit.x"), category: "other", rulePack: "opengrep-rules" };
      const out = dedupe([a, b]);
      expect(out).toMatchObject([{ fingerprint: "a", severity: "high", absorbed: ["b"] }]);
      expect(a.absorbed).toEqual([]);
      expect(fps(dedupe([a, { ...b, line: 5 }]))).toEqual(["a", "b"]);
      expect(fps(dedupe([a, { ...b, ruleId: "py.audit.y" }]))).toEqual(["a", "b"]);
    });

    it("merges a pipeline check that zizmor reports, too", () => {
      const z = { ...f("a", "zizmor", 4, "high", "zizmor/unpinned-uses"), category: "zizmor/unpinned-uses" };
      const o = { ...f("b", "opengrep", 4, "medium", "yaml.x.github-actions-mutable-action-tag"), category: "CWE-1357" };
      expect(fps(dedupe([o, z]))).toEqual(["a"]);
      expect(dedupe([o, { ...o, line: 40 }, z])).toMatchObject([{ fingerprint: "a", absorbed: ["b"] }]); // the same code again
      expect(dedupe([{ ...o, line: 40 }, z])).toHaveLength(2);
      expect(dedupe([{ ...o, ruleId: "yaml.x.other" }, z])).toHaveLength(2);
    });

    it("merges a community rule and levi's own that find the same, only on the same line", () => {
      const own = { ...f("a", "opengrep", 4, "medium", "levi.js.tls-check-off"), category: "CWE-295" };
      const theirs = { ...f("b", "opengrep", 4, "medium", "problem-based-packs.x.bypass-tls-verification"), category: "CWE-319" };
      expect(dedupe([own, theirs])).toMatchObject([{ fingerprint: "a", absorbed: ["b"] }]);
      expect(dedupe([own, { ...theirs, line: 5 }])).toHaveLength(2);
      expect(dedupe([own, { ...theirs, ruleId: "js.other" }])).toHaveLength(2);
    });

    it("merges a secret that two scanners found on one line", () => {
      const g = { ...f("a", "gitleaks", 4, "high", "aws-key"), category: "aws-key" };
      const s = f("b", "opengrep", 4, "high", "generic.secrets.security.detected-aws.detected-aws");
      expect(dedupe([g, s])).toHaveLength(1);
      expect(dedupe([g, { ...s, ruleId: "js.sqli" }])).toHaveLength(2);
    });

    it("merges different scanners within 3 lines and keeps the most severe", () => {
      const out = dedupe([f("a", "semgrep", 10, "medium"), f("b", "opengrep", 12, "high"), f("c", "codeql", 20)]);
      expect(fps(out)).toEqual(["b", "c"]);
      expect(out.find((x) => x.fingerprint === "b")!.absorbed).toEqual(["a"]);
    });

    it("never merges different files or categories", () => {
      expect(fps(dedupe([f("a", "x", 1), { ...f("b", "y", 1), file: "g.ts" }, { ...f("c", "y", 1), category: "CWE-79" }]))).toEqual(["a", "b", "c"]);
    });
  });
});

describe("osv-scanner JSON", () => {
  const json = {
    results: [
      {
        source: { path: "/repo/web/package-lock.json" },
        packages: [
          {
            package: { name: "lodash", version: "4.17.15", ecosystem: "npm" },
            vulnerabilities: [
              { id: "GHSA-p6mc-m468-83gw", summary: "Prototype pollution", affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.19" }] }] }] },
              { id: "GHSA-35jh-r3h4-6jhm", summary: "Command injection", affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ fixed: "4.17.21" }] }] }] },
            ],
            groups: [
              { ids: ["GHSA-p6mc-m468-83gw"], max_severity: "7.4" },
              { ids: ["GHSA-35jh-r3h4-6jhm"], max_severity: "7.2" },
            ],
          },
        ],
      },
    ],
  };

  it("yields dependency findings tagged A03 with fixed versions", () => {
    const fs = parseOsvScannerJson(json, "/repo");
    expect(fs).toHaveLength(2);
    expect(fs[0]!.owaspTop10).toContain("A03");
    expect(fs[0]!.file).toBe("web/package-lock.json");
  });

  it("builds one candidate per package at the highest needed fix, keeping the manifest dir", () => {
    const cands = vulnerableCandidates(parseOsvScannerJson(json, "/repo"));
    expect(cands).toHaveLength(1);
    expect(cands[0]).toMatchObject({ ecosystem: "npm", name: "lodash", version: "4.17.21", from: "4.17.15", dir: "web", fixesSevere: true });
  });
});

describe("version helpers", () => {
  it("compares versions numerically", () => {
    expect(compareVersions("1.10.0", "1.9.9")).toBeGreaterThan(0);
    expect(compareVersions("v2.0.0", "2.0.0")).toBe(0);
    expect(pickFixVersion("1.2.0", ["1.1.9", "1.2.3", "2.0.0"])).toBe("1.2.3");
  });
});

describe("OWASP mapping", () => {
  it("maps 2021 labels to 2025 ids", () => {
    expect(normalizeTop10("A10:2021 - Server-Side Request Forgery")).toBe("A01");
    expect(normalizeTop10("A06:2021 - Vulnerable and Outdated Components")).toBe("A03");
    expect(normalizeTop10("A05:2025")).toBe("A05");
    expect(normalizeTop10("A1:2017")).toBeNull();
  });
  it("maps CWEs to categories and chapters", () => {
    expect(mapOwasp(["CWE-918"])).toEqual({ owaspTop10: ["A01"], asvs: ["V4", "V13"] });
    expect(mapOwasp(["CWE-502"]).owaspTop10).toEqual(["A08"]);
  });
});
