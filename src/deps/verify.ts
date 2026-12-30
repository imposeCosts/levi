import { createPublicKey, verify, X509Certificate } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { run, which } from "../util/exec.js";
import { download } from "./contents.js";
import type { PackageRef } from "./ecosystems.js";
import { fetchJson } from "./sources.js";

/**
 * Checks signatures instead of trusting that they exist:
 *  - npm's registry signature (every package): the version and its hash are what npm signed;
 *  - the Sigstore attestation of an npm or PyPI file, when there is one: that very file came out of
 *    a pipeline of the named repository. `gh attestation verify` does the cryptography for GitHub,
 *    and `npm audit signatures` for npm packages built on GitLab.
 * Neither says that the code is good: a hijacked pipeline signs its malware too.
 */
export type VerifyResult =
  | {
      ok: true;
      /** npm only. */
      signature?: "valid" | "invalid" | "unknown-key";
      /** none: the package has none; unchecked: there is one, but it could not be checked here. */
      attestation: "verified" | "failed" | "none" | "unchecked";
      /** Repository in the verified certificate: owner/name on GitHub, gitlab.com/group/name on GitLab. */
      repository?: string;
      workflow?: string;
      /** The repository the package says it comes from, when it names one there, in the same form. */
      declared?: string;
      detail?: string;
    }
  | { ok: false; error: string };

type Attested = Pick<Extract<VerifyResult, { ok: true }>, "attestation" | "repository" | "workflow" | "detail">;

export const canVerify = (p: { ecosystem: string }) => p.ecosystem === "npm" || p.ecosystem === "pypi";
const SLSA = "https://slsa.dev/provenance/v1";
const SLSA_OLD = "https://slsa.dev/provenance/v0.2";
const GITLAB = "https://gitlab.com";

/** owner/name of a GitHub address in any of the forms manifests use. */
export function githubRepoOf(url: unknown): string | undefined {
  const m = /(?:github\.com[/:]|^github:|^)([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/#?].*)?$/.exec(typeof url === "string" ? url.trim() : "");
  return m && (/github/.test(url as string) || /^[\w.-]+\/[\w.-]+$/.test((url as string).trim())) ? m[1] : undefined;
}
export function gitlabRepoOf(url: unknown): string | undefined {
  const m = /^(?:git\+)?(?:https:\/\/|ssh:\/\/git@|git@|gitlab:)(?:gitlab\.com[/:])?([\w.-]+(?:\/[\w.-]+)+?)(?:\.git)?(?:\/?(?:[#?]|-\/).*)?\/?$/.exec(typeof url === "string" ? url.trim() : "");
  return m && /gitlab(\.com[/:]|:)/.test(url as string) ? `gitlab.com/${m[1]!.replace(/\.git$/, "")}` : undefined;
}
/** owner/name on GitHub, gitlab.com/group/name on GitLab. */
export const repoOf = (url: unknown) => githubRepoOf(url) ?? gitlabRepoOf(url);
export const sameRepo = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

interface NpmKey {
  keyid: string;
  key: string;
  expires: string | null;
}

/** npm signs "name@version:integrity" with one of its published keys. */
export function npmSignature(
  p: { name: string; version: string },
  dist: { integrity?: string; signatures?: Array<{ keyid: string; sig: string }> },
  keys: NpmKey[],
): "valid" | "invalid" | "unknown-key" {
  const message = `${p.name}@${p.version}:${dist.integrity}`;
  let known = false;
  for (const s of dist.signatures ?? []) {
    const k = keys.find((x) => x.keyid === s.keyid);
    if (!k) continue;
    known = true;
    const key = createPublicKey({ key: Buffer.from(k.key, "base64"), format: "der", type: "spki" });
    if (verify("sha256", Buffer.from(message), key, Buffer.from(s.sig, "base64"))) return "valid";
  }
  return known ? "invalid" : "unknown-key";
}

let keys: Promise<NpmKey[] | null> | null = null;
const npmKeys = () =>
  (keys ??= fetchJson<{ keys?: NpmKey[] }>("https://registry.npmjs.org/-/npm/v1/keys")
    .then((r) => (r.data?.keys?.length ? r.data.keys : null))
    .catch(() => null)
    .then((k) => {
      if (!k) keys = null; // try again next time
      return k;
    }));
/** Tests only. */
export const resetNpmKeys = () => {
  keys = null;
};

/** Verify one file against one Sigstore bundle with gh. `repo` must be what the certificate says. */
async function ghVerify(data: Buffer, bundle: unknown, repo: string, o: { alg: "sha256" | "sha512"; predicate: string }): Promise<Attested> {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) return { attestation: "unchecked", detail: "the attestation names no GitHub repository" };
  if (!(await which("gh"))) return { attestation: "unchecked", detail: "gh is not installed" };
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-att-"));
  try {
    writeFileSync(path.join(dir, "artifact"), data);
    writeFileSync(path.join(dir, "bundle.json"), JSON.stringify(bundle));
    const r = await run("gh", ["attestation", "verify", "artifact", "--bundle", "bundle.json", "--repo", repo, "--digest-alg", o.alg, "--predicate-type", o.predicate, "--format", "json"], {
      cwd: dir,
      timeoutMs: 60_000,
      keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"],
      env: { GH_PROMPT_DISABLED: "1", NO_COLOR: "1" },
    });
    return ghAnswer(r);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function ghAnswer(r: { exitCode: number; stdout: string; stderr: string }): Attested {
  if (r.exitCode === 0) {
    const cert = (JSON.parse(r.stdout) as Array<{ verificationResult?: { signature?: { certificate?: { sourceRepositoryURI?: string; buildSignerURI?: string } } } }>)[0]?.verificationResult?.signature
      ?.certificate;
    const repository = githubRepoOf(cert?.sourceRepositoryURI);
    if (!repository) return { attestation: "unchecked", detail: "gh did not say which repository it verified" };
    return { attestation: "verified", repository, workflow: cert?.buildSignerURI?.split("@")[0]?.replace(/^https:\/\/github\.com\//, "") };
  }
  const why = r.stderr.trim().split("\n").filter(Boolean).at(-1)?.slice(0, 200) ?? `exit ${r.exitCode}`;
  // gh says this once it has the trust roots and the bundle does not hold; any other error is about gh itself.
  return /verifying with issuer|verification failed|no attestations? .*match|failed to verify/i.test(r.stderr)
    ? { attestation: "failed", detail: why }
    : { attestation: "unchecked", detail: `gh: ${why}` };
}

const npmPath = (name: string) => (name.startsWith("@") ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name));

/** A text in one of Sigstore's own certificate extensions (1.3.6.1.4.1.57264.1.n, n from 8: DER UTF8String). */
function fulcio(cert: Buffer, n: number): string | undefined {
  const oid = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, n]);
  const at = cert.indexOf(oid);
  if (at < 0) return undefined;
  const read = (i: number, tag: number): { start: number; end: number } | undefined => {
    if (cert[i] !== tag) return undefined;
    const first = cert[i + 1]!;
    const extra = first < 0x80 ? 0 : first & 0x7f;
    if (extra > 2) return undefined;
    const len = extra ? cert.readUIntBE(i + 2, extra) : first;
    const start = i + 2 + extra;
    return start + len <= cert.length ? { start, end: start + len } : undefined;
  };
  const octets = read(at + oid.length, 0x04);
  const text = octets && read(octets.start, 0x0c);
  return text && text.end === octets.end ? cert.subarray(text.start, text.end).toString("utf8") : undefined;
}

/** The GitLab project and pipeline in a certificate that has been verified already. */
export function gitlabIdentity(der: Buffer): { repository: string; workflow: string } | undefined {
  const san = /^URI:(\S+)$/.exec(new X509Certificate(der).subjectAltName ?? "")?.[1] ?? "";
  const source = fulcio(der, 12);
  if (fulcio(der, 8) !== GITLAB || !source?.startsWith(`${GITLAB}/`) || !san.startsWith(`${source}//`)) return undefined;
  return { repository: source.slice("https://".length), workflow: san.slice("https://".length).split("@")[0]! };
}

/**
 * npm has a Sigstore verifier of its own, and unlike gh it accepts other builders than GitHub. It
 * looks at what is installed, so it gets a directory that only says "this version is here"; nothing
 * is downloaded into it or run. It checks the signature, that it is about this name, version and
 * hash, and hands back the bundle it checked.
 */
async function npmVerify(p: PackageRef): Promise<Attested> {
  if (!/^(@[\w.-]+\/)?[\w.-]+$/.test(p.name) || p.name.split("/").some((x) => /^\.+$/.test(x))) return { attestation: "unchecked", detail: "unusual package name" };
  if (!(await which("npm"))) return { attestation: "unchecked", detail: "npm is not installed" };
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-att-"));
  try {
    const at = path.join(dir, "node_modules", ...p.name.split("/"));
    mkdirSync(at, { recursive: true });
    writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "levi-check", version: "0.0.0", private: true, dependencies: { [p.name]: p.version } }));
    writeFileSync(path.join(at, "package.json"), JSON.stringify({ name: p.name, version: p.version }));
    // An empty user configuration: no login is sent along, and no other registry answers.
    writeFileSync(path.join(dir, "npmrc"), "");
    const r = await run("npm", ["audit", "signatures", "--json", "--include-attestations", "--registry=https://registry.npmjs.org/", `--userconfig=${path.join(dir, "npmrc")}`], {
      cwd: dir,
      timeoutMs: 60_000,
    });
    let j: {
      invalid?: Array<{ name?: string; code?: string }>;
      verified?: Array<{
        name?: string;
        version?: string;
        attestationBundles?: Array<{
          predicateType?: string;
          bundle?: { verificationMaterial?: { certificate?: { rawBytes?: string }; x509CertificateChain?: { certificates?: Array<{ rawBytes?: string }> } } };
        }>;
      }>;
    };
    try {
      j = JSON.parse(r.stdout) as typeof j;
    } catch {
      j = {};
    }
    if (j.invalid?.length || /EATTESTATION(VERIFY|SUBJECT)/.test(`${r.stderr}\n${r.stdout}`)) return { attestation: "failed", detail: "npm: the attestation does not hold for this package" };
    const hit = r.exitCode === 0 ? j.verified?.find((x) => x.name === p.name && x.version === p.version) : undefined;
    if (!hit?.attestationBundles)
      return {
        attestation: "unchecked",
        detail: hit || r.exitCode === 0 ? "npm did not return what it checked (needs a recent npm 11)" : `npm audit signatures failed: ${r.stderr.trim().split("\n")[0]?.slice(0, 160)}`,
      };
    const vm = hit.attestationBundles.find((b) => b.predicateType === SLSA_OLD)?.bundle?.verificationMaterial;
    const cert = vm?.certificate?.rawBytes ?? vm?.x509CertificateChain?.certificates?.[0]?.rawBytes;
    const id = cert ? gitlabIdentity(Buffer.from(cert, "base64")) : undefined;
    return id ? { attestation: "verified", ...id } : { attestation: "unchecked", detail: "the signature holds, but it does not come from a gitlab.com pipeline" };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Was this image built by a GitHub workflow of `repo`? `ref` must name a digest. gh asks GitHub for
 * the attestation, and then the image's own registry, where some builds store it.
 */
export async function verifyImage(ref: string, repo: string): Promise<Attested> {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !/^[a-z0-9][\w./:-]*@sha256:[0-9a-f]{64}$/i.test(ref)) return { attestation: "unchecked", detail: "no digest or GitHub repository to check against" };
  if (!(await which("gh"))) return { attestation: "unchecked", detail: "gh is not installed" };
  let none = 0;
  let last = "";
  for (const from of [[], ["--bundle-from-oci"]]) {
    const r = await run("gh", ["attestation", "verify", `oci://${ref}`, "--repo", repo, ...from, "--format", "json"], {
      timeoutMs: 60_000,
      keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"],
      env: { GH_PROMPT_DISABLED: "1", NO_COLOR: "1" },
    });
    const g = ghAnswer(r);
    if (g.attestation === "verified" || g.attestation === "failed") return g;
    if (/HTTP 404|no attestations found/i.test(r.stderr)) none++;
    else last = g.detail ?? "";
  }
  return none === 2 ? { attestation: "none" } : { attestation: "unchecked", detail: last };
}

async function verifyNpm(p: PackageRef): Promise<VerifyResult> {
  const at = `${npmPath(p.name)}/${encodeURIComponent(p.version)}`;
  const doc = await fetchJson<{
    dist?: { tarball?: string; integrity?: string; signatures?: Array<{ keyid: string; sig: string }>; attestations?: { url?: string } };
    repository?: string | { url?: string };
  }>(`https://registry.npmjs.org/${at}`);
  const dist = doc.data?.dist;
  if (!dist?.integrity) return { ok: false, error: `npm gave no hash for this version (HTTP ${doc.status})` };
  const known = await npmKeys();
  const signature = known && dist.signatures?.length ? npmSignature(p, dist, known) : undefined;
  const repo = doc.data?.repository;
  const base = { ok: true as const, ...(signature ? { signature } : {}), declared: repoOf(typeof repo === "string" ? repo : repo?.url) };
  if (!dist.attestations) return { ...base, attestation: "none" };

  // The address is built here, not taken from the document.
  const att = await fetchJson<{ attestations?: Array<{ predicateType?: string; bundle?: { dsseEnvelope?: { payload?: string } } }> }>(
    `https://registry.npmjs.org/-/npm/v1/attestations/${npmPath(p.name)}@${encodeURIComponent(p.version)}`,
  );
  const slsa = att.data?.attestations?.find((a) => a.predicateType === SLSA);
  // npm on GitLab writes the older format.
  if (!slsa && att.data?.attestations?.some((a) => a.predicateType === SLSA_OLD)) return { ...base, ...(await npmVerify(p)) };
  if (!slsa?.bundle?.dsseEnvelope?.payload) return { ...base, attestation: "unchecked", detail: "no SLSA v1 provenance in the answer" };
  // Only a claim until gh has compared it with the certificate.
  const st = JSON.parse(Buffer.from(slsa.bundle.dsseEnvelope.payload, "base64").toString("utf8")) as {
    predicate?: { buildDefinition?: { externalParameters?: { workflow?: { repository?: string } } } };
  };
  const claimed = st.predicate?.buildDefinition?.externalParameters?.workflow?.repository;
  if (!claimed || !claimed.startsWith("https://github.com/")) return { ...base, attestation: "unchecked", detail: "not built on GitHub or GitLab; levi cannot check other builders" };
  const sha512 = /(?:^|\s)sha512-([A-Za-z0-9+/=]+)/.exec(dist.integrity)?.[1];
  const data = await download(dist.tarball ?? "", "registry.npmjs.org", Buffer.from(sha512 ?? "", "base64").toString("hex"), "sha512");
  return { ...base, ...(await ghVerify(data, slsa.bundle, githubRepoOf(claimed) ?? "", { alg: "sha512", predicate: SLSA })) };
}

async function verifyPypi(p: PackageRef): Promise<VerifyResult> {
  type F = { filename?: string; url?: string; digests?: { sha256?: string }; packagetype?: string };
  const doc = await fetchJson<{ urls?: F[]; info?: { project_urls?: Record<string, string> | null; home_page?: string | null } }>(
    `https://pypi.org/pypi/${encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}/json`,
  );
  const files = doc.data?.urls ?? [];
  // One file is enough to see who built the release; the smallest one keeps the download short.
  const f = files.find((x) => x.packagetype === "sdist") ?? files[0];
  if (!f?.filename || !f.url) return { ok: false, error: `PyPI lists no files for this version (HTTP ${doc.status})` };
  const urls = Object.entries(doc.data?.info?.project_urls ?? {});
  const source =
    urls.find(([k]) => /^(source|source code|repository|code|github)$/i.test(k))?.[1] ??
    urls.map(([, v]) => v).find((v) => /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/?$/.test(v)) ??
    doc.data?.info?.home_page;
  const declared = /github\.com/.test(source ?? "") ? githubRepoOf(source) : undefined;
  const base = { ok: true as const, declared };
  const prov = await fetchJson<{
    attestation_bundles?: Array<{
      publisher?: { kind?: string; repository?: string };
      attestations?: Array<{ envelope?: { statement?: string; signature?: string }; verification_material?: { certificate?: string; transparency_entries?: unknown[] } }>;
    }>;
  }>(`https://pypi.org/integrity/${encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}/${encodeURIComponent(f.filename)}/provenance`);
  if (prov.status === 404) return { ...base, attestation: "none" };
  const bundle = prov.data?.attestation_bundles?.[0];
  const a = bundle?.attestations?.[0];
  if (!a?.envelope || !a.verification_material) return { ...base, attestation: "unchecked", detail: `PyPI gave no readable attestation (HTTP ${prov.status})` };
  if (bundle!.publisher?.kind !== "GitHub")
    return { ...base, attestation: "unchecked", detail: `published from ${bundle!.publisher?.kind ?? "an unknown service"}; levi can only check GitHub builds of PyPI packages` };
  const predicate = (JSON.parse(Buffer.from(a.envelope.statement ?? "", "base64").toString("utf8")) as { predicateType?: string }).predicateType;
  if (!predicate) return { ...base, attestation: "unchecked", detail: "the attestation has no type" };
  // PyPI's format holds the same parts as a Sigstore bundle under other names (PEP 740).
  const sigstore = {
    mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: { certificate: { rawBytes: a.verification_material.certificate }, tlogEntries: a.verification_material.transparency_entries },
    dsseEnvelope: { payload: a.envelope.statement, payloadType: "application/vnd.in-toto+json", signatures: [{ sig: a.envelope.signature }] },
  };
  const data = await download(f.url, "files.pythonhosted.org", f.digests?.sha256 ?? "");
  return { ...base, ...(await ghVerify(data, sigstore, bundle!.publisher.repository ?? "", { alg: "sha256", predicate })) };
}

export async function verifyPackage(p: PackageRef): Promise<VerifyResult> {
  try {
    return p.ecosystem === "npm" ? await verifyNpm(p) : p.ecosystem === "pypi" ? await verifyPypi(p) : { ok: false, error: `no signatures to check for ${p.ecosystem}` };
  } catch (e) {
    return { ok: false, error: (e as Error).message.slice(0, 200) };
  }
}
