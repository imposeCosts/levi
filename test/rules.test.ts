import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import YAML from "yaml";
import { BUILTIN_RULES, isNamedRules } from "../src/scanners/rules.js";
import { normalizeRuleId } from "../src/scanners/normalize.js";

interface Rule {
  id: string;
  message: string;
  severity: string;
  metadata: { cwe: string[]; owasp: string[]; confidence: string; references?: string[] };
}
const files = readdirSync(BUILTIN_RULES).filter((f) => f.endsWith(".yaml"));
const rules = files.flatMap((f) => (YAML.parse(readFileSync(path.join(BUILTIN_RULES, f), "utf8")) as { rules: Rule[] }).rules.map((r) => ({ ...r, file: f })));

const FIXTURES = path.join(import.meta.dirname, "fixtures", "rules");
/** "ruleid: x" above a line says that rule x must report it, "ok: x" that it must not. */
const examples = readdirSync(FIXTURES).flatMap((file) =>
  readFileSync(path.join(FIXTURES, file), "utf8")
    .split("\n")
    .flatMap((l, i) => {
      const m = /(?:#|\/\/|\{\/\*) (ruleid|ok): (\S+)(?: \*\/\})?$/.exec(l);
      return m ? [{ file, line: i + 2, id: m[2]!, bad: m[1] === "ruleid" }] : [];
    }),
);

describe("levi's own rules", () => {
  it("have an id of their own and say what they are about", () => {
    expect(new Set(rules.map((r) => r.id)).size).toBe(rules.length);
    for (const r of rules) {
      expect(r.id).toMatch(/^levi\.(js|php|python)\.[a-z-]+$/);
      expect(normalizeRuleId(`home.me.levi.rules.${r.id}`)).toBe(r.id);
      expect(["ERROR", "WARNING"]).toContain(r.severity);
      expect(r.metadata.cwe[0]).toMatch(/^CWE-\d+: /);
      expect(r.metadata.owasp[0]).toMatch(/^A\d\d:2025 - /);
      expect(isNamedRules(r.id)).toBe(false);
    }
  });

  const owasp = rules.filter((r) => r.file.startsWith("owasp-"));
  it.each(owasp.map((r) => [r.id, r] as const))("%s names its cheat sheet and has examples of both kinds", (id, r) => {
    const sheet = r.metadata.references![0]!;
    expect(sheet).toMatch(/^https:\/\/cheatsheetseries\.owasp\.org\/cheatsheets\/\w+_Cheat_Sheet\.html$/);
    expect(r.message).toContain(sheet);
    expect(examples.some((e) => e.id === id && e.bad)).toBe(true);
    expect(examples.some((e) => e.id === id && !e.bad)).toBe(true);
    const row = readFileSync(path.join(import.meta.dirname, "..", "docs", "rule-coverage.md"), "utf8")
      .split("\n")
      .find((l) => l.includes(`(${sheet})`));
    expect(row).toContain(`\`${id}\``);
  });
});

const opengrep = (process.env.PATH ?? "").split(path.delimiter).some((d) => d && existsSync(path.join(d, "opengrep")));
describe.runIf(opengrep)("levi's own rules, with opengrep", () => {
  it("report the vulnerable examples and nothing else", { timeout: 60_000 }, () => {
    const out = execFileSync(
      "opengrep",
      [
        "scan",
        "--json",
        "--quiet",
        "--no-git-ignore",
        ...files.filter((f) => f.startsWith("owasp-")).flatMap((f) => ["--config", path.join(BUILTIN_RULES, f)]),
        ...readdirSync(FIXTURES).map((f) => path.join(FIXTURES, f)),
      ],
      {
        encoding: "utf8",
        maxBuffer: 50e6,
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
    const r = JSON.parse(out) as { errors: unknown[]; results: Array<{ check_id: string; path: string; start: { line: number } }> };
    expect(r.errors).toEqual([]);
    const at = (e: { file: string; line: number; id: string }) => `${e.file}:${e.line} ${e.id}`;
    const found = new Set(r.results.map((x) => at({ file: path.basename(x.path), line: x.start.line, id: normalizeRuleId(x.check_id) })));
    expect([...found].sort()).toEqual(
      examples
        .filter((e) => e.bad)
        .map(at)
        .sort(),
    );
  });
});
