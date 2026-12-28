import { describe, expect, it } from "vitest";
import { renderMarkdown } from "../src/util/markdown-term.js";

describe("renderMarkdown", () => {
  it("strips markup and wraps list items with a hanging indent", () => {
    const got = renderMarkdown("## Title\n\n1. **Database** rules in `app.js` apply here\n- short", { width: 24, color: false });
    expect(got).toBe("Title\n\n1. Database rules in\n   app.js apply here\n• short");
  });

  it("lays out tables, falling back to lists when narrow", () => {
    const table = "| id | risk |\n|---|---|\n| T1 | **high** |";
    expect(renderMarkdown(table, { width: 40, color: false })).toBe("id  risk\n──  ────\nT1  high");
    expect(renderMarkdown(table, { width: 5, color: false })).toBe("id: T1\nrisk: high");
  });

  it("keeps link addresses and leaves lone asterisks alone", () => {
    expect(renderMarkdown("[docs](https://example.com) *now*, 2 * 3 * 4", { width: 80, color: false })).toBe("docs (https://example.com) now, 2 * 3 * 4");
  });

  it("leaves code blocks alone", () => {
    expect(renderMarkdown("```sql\nSELECT **1**;\n```", { width: 10, color: false })).toBe("  │ SELECT **1**;");
  });
});
