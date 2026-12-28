import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { applyProfile, init, parseProfile, resolveMode } from "../src/commands/init.js";
import { ProjectFacts, ThreatModel } from "../src/config/schema.js";
import { renderThreatModel } from "../src/report/threat-model-md.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

const facts = (over: Partial<ProjectFacts> = {}) => ProjectFacts.parse({ name: "app", detectedAt: "2026-12-23T00:00:00Z", ...over });

describe("init: choosing the mode", () => {
  it("asks at a terminal when nothing was chosen", () => {
    expect(resolveMode({}, true)).toBe("ask");
    expect(resolveMode({ agent: true, interview: true }, true)).toBe("ask"); // commander defaults
  });

  it("runs auto without a terminal", () => {
    expect(resolveMode({}, false)).toBe("auto");
  });

  it("honours --mode and the older flags without asking", () => {
    expect(resolveMode({ mode: "guided" }, true)).toBe("guided");
    expect(resolveMode({ mode: "interview" }, false)).toBe("interview");
    expect(resolveMode({ agent: false }, true)).toBe("interview");
    expect(resolveMode({ interview: false }, true)).toBe("auto");
  });
});

describe("init: the agent's reading of the profile", () => {
  it("keeps valid fields and drops bad ones", () => {
    expect(
      parseProfile({
        exposure: "internet",
        dataSensitivity: ["pii", "pii", "nuclear-codes", 4],
        authModel: "OIDC via\nAuth0",
        deployTarget: "x".repeat(500),
        asvsLevel: "2",
      }),
    ).toEqual({ exposure: "internet", dataSensitivity: ["pii"], authModel: "OIDC via Auth0", deployTarget: "x".repeat(120), asvsLevel: 2 });
  });

  it("ignores unknowns, empties and junk", () => {
    expect(parseProfile({ exposure: "unknown", dataSensitivity: [], authModel: "  ", asvsLevel: 7 })).toEqual({});
    expect(parseProfile(undefined)).toEqual({});
    expect(parseProfile("internet")).toEqual({});
  });

  it("fills the profile and marks it as the agent's", () => {
    const p = applyProfile(facts(), { exposure: "internal", asvsLevel: 2 });
    expect(p).toMatchObject({ exposure: "internal", asvsLevel: 2, profileBy: "agent", authModel: "" });
  });

  it("never overrides the owner's answers", () => {
    const owner = facts({ exposure: "library", profileBy: "owner" });
    expect(applyProfile(owner, { exposure: "internet" })).toBe(owner);
  });

  it("leaves detection alone when the agent found nothing", () => {
    const f = facts({ exposure: "internet" });
    expect(applyProfile(f, {})).toBe(f);
  });

  it("flags an unconfirmed profile in threat-model.md", () => {
    const tm = ThreatModel.parse({ system: "app", context: "c", provenance: { mode: "bootstrap", date: "2026-12-23" } });
    expect(renderThreatModel(tm, facts({ profileBy: "agent" }))).toContain("not yet confirmed by the owner");
    expect(renderThreatModel(tm, facts({ profileBy: "owner" }))).not.toContain("not yet confirmed");
  });
});

describe("init --mode interview without a terminal", () => {
  it("writes .levi/ without calling an agent", async () => {
    const root = mkdtempSync(path.join(os.tmpdir(), "levi-init-"));
    dirs.push(root);
    writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "demo", dependencies: { express: "^5.0.0" } }));
    await init(root, { mode: "interview" });
    const tm = readFileSync(path.join(root, ".levi", "threat-model.yaml"), "utf8");
    expect(tm).toContain("mode: interview");
    expect(readFileSync(path.join(root, ".levi", "project.yaml"), "utf8")).toContain("profileBy: detected");
  });
});
