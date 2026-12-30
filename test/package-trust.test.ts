import { generateKeyPairSync, sign } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DepPolicy } from "../src/config/schema.js";
import type { Evidence } from "../src/deps/evidence.js";
import { evaluate } from "../src/deps/gate.js";
import { healthLookup, healthNotes } from "../src/deps/health.js";
import { licenseAllowed } from "../src/deps/licenses.js";
import { githubRepoOf, resetNpmKeys, verifyPackage } from "../src/deps/verify.js";
import { createHash } from "node:crypto";
import { isolate, programs, ran, stubFetch } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
beforeEach(() => {
  programs.clear();
  ran.length = 0;
  resetNpmKeys();
});
const rules = (allow: string[], deny: string[] = []) => ({ allow, deny });
const NOW = new Date("2026-12-01T00:00:00Z");

describe("licences", () => {
  it("evaluates SPDX expressions", () => {
    const deny = rules([], ["AGPL-*", "GPL-3.0-only"]);
    expect(licenseAllowed("MIT", deny)).toBe(true);
    expect(licenseAllowed("agpl-3.0-only", deny)).toBe(false);
    expect(licenseAllowed("MIT OR AGPL-3.0-only", deny)).toBe(true);
    expect(licenseAllowed("MIT AND AGPL-3.0-only", deny)).toBe(false);
    expect(licenseAllowed("(MIT OR GPL-3.0-only) AND AGPL-1.0-only", deny)).toBe(false);
    expect(licenseAllowed("Apache-2.0 WITH LLVM-exception", rules(["Apache-2.0"]))).toBe(true);
    expect(licenseAllowed("ISC", rules(["MIT"]))).toBe(false);
  });
  it("does not guess", () => {
    for (const t of [undefined, "", "SEE LICENSE IN x.txt", "non-standard", "MIT OR", "(MIT", "MIT)", "UNLICENSED"]) expect(licenseAllowed(t, rules(["MIT"])), String(t)).toBeNull();
    expect(licenseAllowed("MIT AND non-standard", rules(["MIT"]))).toBeNull();
    expect(licenseAllowed("UNLICENSED", rules([], ["UNLICENSED"]))).toBe(false);
  });
});

describe("upkeep", () => {
  it("reads each registry", async () => {
    stubFetch([
      [/pypi/, { info: { version: "2" }, urls: [{ upload_time_iso_8601: "2024-01-01" }], ownership: { organization: null, roles: [{}] } }],
      [/crates.*owners/, { users: [{ kind: "user" }] }],
      [/crates/, { crate: { max_stable_version: "3" }, versions: [{ num: "1", created_at: "2020-01-01", license: "MIT/Apache-2.0" }] }],
      [/owners\.json/, [{}, {}]],
      [/rubygems/, [{ number: "4", created_at: "2021-01-01", licenses: ["MIT", "Ruby"] }]],
      [/packagist/, { package: { maintainers: [{}], versions: { "dev-main": { version: "dev-main", time: "2026-01-01" }, v5: { version: "v5", time: "2022-01-01", license: ["MIT"] } } } }],
    ]);
    const at = (ecosystem: string, version: string, name = "x") => healthLookup({ ecosystem: ecosystem as "npm", name, version }, { ok: true }, { ok: false, error: "" });
    expect(await at("pypi", "2")).toMatchObject({ latest: "2", latestAt: "2024-01-01", maintainers: 1 });
    expect(await at("cargo", "1")).toMatchObject({ latest: "3", maintainers: 1, license: "MIT OR Apache-2.0" });
    expect(await at("rubygems", "4")).toMatchObject({ maintainers: 2, license: "MIT OR Ruby" });
    expect(await at("packagist", "5", "a/b")).toMatchObject({ latest: "5", latestAt: "2022-01-01", maintainers: 1, license: "MIT" });
    expect(await at("go", "1")).toMatchObject({ ok: false });
  });
  it("does not count an organisation as nobody", async () => {
    stubFetch([[/pypi/, { info: {}, ownership: { organization: "o", roles: [] } }]]);
    const h = await healthLookup({ ecosystem: "pypi", name: "x", version: "1" }, { ok: true }, { ok: true, licenses: ["MIT"] } as never);
    expect(h).toMatchObject({ ok: true, license: "MIT" });
    expect(healthNotes(h, DepPolicy.parse({}).health, NOW)).toEqual([]);
  });
});

const c = { ecosystem: "npm" as const, name: "x", version: "2.0.0", from: "1.0.0", reason: "outdated" as const };
const ev = (o: Partial<Evidence> = {}): Evidence =>
  ({
    package: c,
    collectedAt: "",
    osv: { ok: true, ids: [], malicious: [] },
    ghsa: { ok: true, malware: [] },
    socket: { ok: true, alerts: [] },
    depsDev: { ok: true, publishedAt: "2026-01-01T00:00:00Z", provenance: true, scorecard: 9 },
    registry: { ok: true, publishedAt: "2026-01-01T00:00:00Z" },
    ...o,
  }) as Evidence;
const gate = (o: Partial<Evidence>, policy: object = {}) => evaluate(c, ev(o), DepPolicy.parse(policy), NOW);
const old = { ok: true as const, latestAt: "2020-01-01", maintainers: 1, license: "GPL-3.0-only" };

describe("the gate", () => {
  it("notes poor upkeep, and asks only when told to", () => {
    const g = gate({ health: old });
    expect(g.verdict).toBe("allow");
    expect(g.notes?.join("\n")).toMatch(/no new release for 8\d months[\s\S]*one person can publish/);
    expect(gate({ health: old }, { health: { review: true } }).verdict).toBe("review");
    expect(gate({ health: old }, { health: { review: true }, trusted: ["npm:x"] }).verdict).toBe("allow");
  });
  it("holds a licence the policy does not allow, and asks about an unknown one", () => {
    expect(gate({ health: old }, { licenses: { deny: ["GPL-*"] } })).toMatchObject({ verdict: "hold", reasons: ["licence GPL-3.0-only is not allowed by the policy"] });
    expect(gate({ health: { ok: false, error: "x" } }, { licenses: { allow: ["MIT"] } }).verdict).toBe("review");
    expect(gate({ health: { ok: false, error: "x" } }, { licenses: { deny: ["GPL-*"] } }).notes).toContain("licence unknown");
  });
  it("blocks a wrong npm signature, and leaves a failed attestation to a person", () => {
    const v = (o: object) => ({ verification: { ok: true, attestation: "none", ...o } as Evidence["verification"] });
    expect(gate(v({ signature: "invalid" })).verdict).toBe("block");
    expect(gate(v({ attestation: "failed", detail: "d" }))).toMatchObject({ verdict: "review", needsHuman: true });
    expect(gate(v({ attestation: "verified", repository: "evil/x", declared: "good/x" })).signals[0]).toContain("built from evil/x, but the package says its source is good/x");
    expect(gate(v({ attestation: "verified", repository: "Good/x", declared: "good/X", workflow: "w" }))).toMatchObject({ verdict: "allow", notes: ["attestation verified: built by w"] });
  });
  it("wants a checked attestation where provenance is required", () => {
    const p = { requireProvenance: ["npm"] };
    expect(gate({ verification: { ok: true, attestation: "unchecked", detail: "gh is not installed" } }, p)).toMatchObject({
      verdict: "review",
      signals: ["provenance could not be verified: gh is not installed"],
    });
    expect(gate({ verification: { ok: false, error: "offline" } }, p).verdict).toBe("review");
    expect(gate({ verification: { ok: true, attestation: "verified", repository: "a/b" } }, p).verdict).toBe("allow");
  });
  it("takes its own verified attestation when deps.dev does not know the new version yet", () => {
    const depsDev = { ok: true, publishedAt: "2026-01-01T00:00:00Z", provenance: false, scorecard: 9 } as Evidence["depsDev"];
    const previous = (provenanceRepo?: string) => ({ ok: true, provenance: true, provenanceRepo }) as never;
    const by = (attestation: string, repository?: string) => ({ ok: true, attestation, repository }) as Evidence["verification"];
    const good = previous("https://github.com/good/x");
    expect(gate({ depsDev, previous: good, verification: by("verified", "Good/x") })).toMatchObject({ verdict: "allow", signals: [] });
    // Somebody who took the package over can attest a build of their own repository.
    expect(gate({ depsDev, previous: good, verification: by("verified", "evil/x") })).toMatchObject({
      verdict: "review",
      signals: ["built from another repository: 1.0.0 from good/x, 2.0.0 from evil/x"],
    });
    // Nothing to compare with, or nothing verified.
    expect(gate({ depsDev, previous: previous(), verification: by("verified", "good/x") }).signals[0]).toContain("provenance disappeared");
    for (const v of [by("none"), by("unchecked"), by("failed"), { ok: false as const, error: "offline" }, undefined]) {
      expect(gate({ depsDev, previous: good, verification: v })).toMatchObject({ verdict: "review", signals: expect.arrayContaining([expect.stringContaining("provenance disappeared")]) });
    }
  });
  it("notices a release built from another repository", () => {
    const dd = (provenanceRepo: string) => ({ ok: true, publishedAt: "2026-01-01T00:00:00Z", provenance: true, provenanceRepo }) as Evidence["depsDev"];
    expect(gate({ depsDev: dd("https://github.com/evil/x"), previous: dd("https://github.com/good/x") as never }).verdict).toBe("review");
  });
});

describe("verification", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const tgz = Buffer.from("package");
  const integrity = `sha512-${createHash("sha512").update(tgz).digest("base64")}`;
  const sig = (text: string) => sign("sha256", Buffer.from(text), privateKey).toString("base64");
  const keys = { keys: [{ keyid: "k", key: publicKey.export({ format: "der", type: "spki" }).toString("base64"), expires: null }] };
  const p = { ecosystem: "npm" as const, name: "x", version: "1.0.0" };
  const statement = (repository: string) => Buffer.from(JSON.stringify({ predicate: { buildDefinition: { externalParameters: { workflow: { repository } } } } })).toString("base64");
  function npm(o: { sig?: string; attested?: boolean; tarball?: string; body?: Buffer; repo?: string; integrity?: string } = {}) {
    return stubFetch([
      [/v1\/keys/, keys],
      [/v1\/attestations/, { attestations: [{ predicateType: "https://slsa.dev/provenance/v1", bundle: { dsseEnvelope: { payload: statement(o.repo ?? "https://github.com/good/x") } } }] }],
      [/\.tgz/, () => new Response(new Uint8Array(o.body ?? tgz))],
      [
        /registry\.npmjs/,
        {
          repository: { url: "git+https://github.com/good/x.git" },
          dist: {
            integrity: o.integrity ?? integrity,
            tarball: o.tarball ?? "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            signatures: [{ keyid: "k", sig: o.sig ?? sig(`x@1.0.0:${integrity}`) }],
            ...(o.attested ? { attestations: { url: "https://evil.example/a" } } : {}),
          },
        },
      ],
    ]);
  }
  const gh = (o: object) => programs.set("gh", () => ({ exitCode: 0, stdout: "", stderr: "", ...o }));
  const cert = (r: string) =>
    JSON.stringify([
      { verificationResult: { signature: { certificate: { sourceRepositoryURI: `https://github.com/${r}`, buildSignerURI: `https://github.com/${r}/.github/workflows/r.yml@refs/heads/main` } } } },
    ]);

  it("checks npm's own signature", async () => {
    npm();
    expect(await verifyPackage(p)).toMatchObject({ signature: "valid", attestation: "none", declared: "good/x" });
    npm({ sig: sig("x@1.0.0:sha512-other") });
    expect(await verifyPackage(p)).toMatchObject({ signature: "invalid" });
    npm({ integrity: `sha512-${"A".repeat(86)}==` });
    expect(await verifyPackage(p)).toMatchObject({ signature: "invalid" });
  });

  it("lets gh check the attestation against the downloaded file", async () => {
    gh({ stdout: cert("good/x") });
    const urls = npm({ attested: true });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "verified", repository: "good/x", workflow: "good/x/.github/workflows/r.yml" });
    expect(urls.join(" ")).not.toContain("evil.example");
    const call = ran.find((r) => r.cmd === "gh")!;
    expect(call.args.slice(0, 7)).toEqual(["attestation", "verify", "artifact", "--bundle", "bundle.json", "--repo", "good/x"]);
  });

  it("tells a bad attestation from one it could not check", async () => {
    gh({ exitCode: 1, stderr: 'Error: verifying with issuer "sigstore.dev"' });
    npm({ attested: true });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "failed" });
    gh({ exitCode: 1, stderr: "error creating Sigstore verifier: no valid Sigstore verifiers could be initialized" });
    npm({ attested: true });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "unchecked" });
    programs.clear();
    npm({ attested: true });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "unchecked", detail: "gh is not installed" });
    npm({ attested: true, repo: "https://gitlab.com/a/b" });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "unchecked" });
    npm({ attested: true, repo: "https://github.com/--owner=x" });
    expect(await verifyPackage(p)).toMatchObject({ attestation: "unchecked" });
  });

  it("refuses a file that is not the signed one, or from elsewhere", async () => {
    gh({ stdout: cert("good/x") });
    npm({ attested: true, body: Buffer.from("other") });
    expect(await verifyPackage(p)).toMatchObject({ ok: false, error: "archive does not match the registry's sha512" });
    npm({ attested: true, tarball: "https://evil.example/x.tgz" });
    expect(await verifyPackage(p)).toMatchObject({ ok: false, error: "unexpected download host evil.example" });
    expect(ran.some((r) => r.cmd === "gh")).toBe(false);
  });

  it("reads repository addresses", () => {
    for (const u of ["git+https://github.com/a/b.git", "git@github.com:a/b.git", "github:a/b", "a/b", "https://github.com/a/b/tree/main/x"]) expect(githubRepoOf(u), u).toBe("a/b");
    for (const u of ["https://gitlab.com/a/b", "", undefined]) expect(githubRepoOf(u)).toBeUndefined();
  });
});
