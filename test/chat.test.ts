import { describe, expect, it } from "vitest";
import { telemetryEnabled, usageReport } from "../src/knowledge/telemetry.js";
import { chatPrompt, contextStatus } from "../src/commands/chat.js";
import { toolsFor } from "../src/tools/registry.js";

describe("telemetry", () => {
  it("can be switched off and sends nothing identifying", () => {
    expect(telemetryEnabled({ DO_NOT_TRACK: "1" })).toBe(false);
    expect(telemetryEnabled({ LEVI_TELEMETRY: "off" })).toBe(false);
    expect(Object.keys(usageReport("scan", "0.1.0")).sort()).toEqual(["arch", "client", "command", "node", "os", "run", "version"]);
  });
});

describe("chat", () => {
  it("gets only read tools", () => {
    const names = toolsFor("chat").map((t) => t.name);
    expect(names).toContain("read_file");
    for (const n of ["edit_file", "write_test_file", "run_tests", "run_test_files"]) expect(names).not.toContain(n);
  });

  it("reports how much history still fits", () => {
    expect(contextStatus([])).toBe("100% context left");
    expect(contextStatus([{ question: "q", answer: "x".repeat(12_000) }])).toBe("49% context left");
    expect(contextStatus([{ question: "q", answer: "x".repeat(30_000) }])).toContain("1 oldest message forgotten");
  });

  it("carries earlier turns, dropping the oldest when long", () => {
    const prompt = chatPrompt(
      "ctx",
      [
        { question: "old", answer: "x".repeat(30_000) },
        { question: "recent", answer: "yes" },
      ],
      "next?",
    );
    expect(prompt).toContain("recent");
    expect(prompt).not.toContain("Developer: old");
    expect(prompt.endsWith("Developer: next?")).toBe(true);
  });
});
