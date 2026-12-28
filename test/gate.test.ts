import { describe, expect, it } from "vitest";
import { DepPolicy } from "../src/config/schema.js";
import type { Candidate, Evidence } from "../src/deps/evidence.js";
import { evaluate } from "../src/deps/gate.js";

const policy = DepPolicy.parse({});
const now = new Date("2026-12-22T00:00:00Z");
const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();

const cand = (over: Partial<Candidate> = {}): Candidate => ({ ecosystem: "npm", name: "left-pad", version: "1.4.0", from: "1.3.0", reason: "outdated", ...over });

function ev(over: Partial<Evidence> = {}): Evidence {
  return {
    package: { ecosystem: "npm", name: "left-pad", version: "1.4.0", from: "1.3.0" },
    collectedAt: now.toISOString(),
    osv: { ok: true, ids: [], malicious: [] },
    ghsa: { ok: true, malware: [] },
    socket: { ok: true, alerts: [] },
    depsDev: { ok: true, publishedAt: daysAgo(30), provenance: true, scorecard: 7 },
    registry: { ok: true, publishedAt: daysAgo(30), installScripts: [], previousInstallScripts: [], publisher: "alice", previousPublisher: "alice", maintainersAdded: [] },
    ...over,
  };
}

describe("supply-chain gate", () => {
  it("allows a clean, aged update", () => {
    expect(evaluate(cand(), ev(), policy, now).verdict).toBe("allow");
  });

  it("blocks OSV malicious-package advisories", () => {
    const d = evaluate(cand(), ev({ osv: { ok: true, ids: ["MAL-2026-1"], malicious: ["MAL-2026-1"] } }), policy, now);
    expect(d.verdict).toBe("block");
    expect(d.reasons[0]).toMatch(/MAL-2026-1/);
  });

  it("blocks GitHub malware advisories", () => {
    expect(evaluate(cand(), ev({ ghsa: { ok: true, malware: [{ id: "GHSA-xxxx", summary: "bad" }] } }), policy, now).verdict).toBe("block");
  });

  it("blocks Socket malware and critical supply-chain alerts", () => {
    expect(evaluate(cand(), ev({ socket: { ok: true, alerts: [{ type: "malware", severity: "critical" }] } }), policy, now).verdict).toBe("block");
    expect(
      evaluate(cand(), ev({ socket: { ok: true, alerts: [{ type: "somethingNew", severity: "critical", category: "supplyChainRisk" }] } }), policy, now).verdict,
    ).toBe("block");
  });

  it("malware beats urgency: a severe fix that is malicious is still blocked", () => {
    const d = evaluate(cand({ fixesSevere: true }), ev({ osv: { ok: true, ids: ["MAL-1"], malicious: ["MAL-1"] } }), policy, now);
    expect(d.verdict).toBe("block");
  });

  it("holds versions inside the cooldown", () => {
    const d = evaluate(cand(), ev({ registry: { ok: true, publishedAt: daysAgo(2) } }), policy, now);
    expect(d.verdict).toBe("hold");
    expect(d.reasons[0]).toMatch(/cooldown/);
  });

  it("sends a severe fix inside the cooldown to review and requires a human", () => {
    const d = evaluate(cand({ fixesSevere: true, reason: "vulnerability" }), ev({ registry: { ok: true, publishedAt: daysAgo(1) } }), policy, now);
    expect(d.verdict).toBe("review");
    expect(d.needsHuman).toBe(true);
  });

  it("reviews new install scripts and publisher changes", () => {
    const d = evaluate(
      cand(),
      ev({ registry: { ok: true, publishedAt: daysAgo(30), installScripts: ["postinstall"], previousInstallScripts: [], publisher: "mallory", previousPublisher: "alice" } }),
      policy,
      now,
    );
    expect(d.verdict).toBe("review");
    expect(d.signals.join(" ")).toMatch(/postinstall/);
    expect(d.signals.join(" ")).toMatch(/mallory/);
  });

  it("reviews Socket review-level alerts and low Scorecard", () => {
    expect(evaluate(cand(), ev({ socket: { ok: true, alerts: [{ type: "installScripts" }] } }), policy, now).verdict).toBe("review");
    expect(evaluate(cand(), ev({ depsDev: { ok: true, publishedAt: daysAgo(30), provenance: true, scorecard: 2 } }), policy, now).verdict).toBe("review");
  });

  it("trusted packages skip review signals but not malware checks", () => {
    const trusted = DepPolicy.parse({ trusted: ["npm:left-pad"] });
    expect(evaluate(cand(), ev({ socket: { ok: true, alerts: [{ type: "installScripts" }] } }), trusted, now).verdict).toBe("allow");
    expect(evaluate(cand(), ev({ osv: { ok: true, ids: ["MAL-1"], malicious: ["MAL-1"] } }), trusted, now).verdict).toBe("block");
  });

  it("deny list blocks", () => {
    expect(evaluate(cand(), ev(), DepPolicy.parse({ deny: ["npm:left-pad"] }), now).verdict).toBe("block");
  });

  it("fails closed when no source answers", () => {
    const down = { ok: false as const, error: "timeout" };
    const d = evaluate(cand(), ev({ osv: down, ghsa: down, socket: down, depsDev: down, registry: down }), policy, now);
    expect(d.verdict).toBe("hold");
  });

  it("holds when Socket is required but unavailable", () => {
    const d = evaluate(cand(), ev({ socket: { ok: false, error: "no key", skipped: true } }), DepPolicy.parse({ requireSocket: true }), now);
    expect(d.verdict).toBe("hold");
  });

  it("blocks versions missing from the registry", () => {
    const d = evaluate(cand(), ev({ registry: { ok: false, error: "npm: version 1.4.0 not found (unpublished?)" } }), policy, now);
    expect(d.verdict).toBe("block");
  });

  it("reviews when the publish date is unknown", () => {
    const d = evaluate(cand(), ev({ registry: { ok: true }, depsDev: { ok: true, provenance: true } }), policy, now);
    expect(d.verdict).toBe("review");
  });
});
