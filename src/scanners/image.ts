import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { type Finding, SEVERITY_ORDER, type Severity, severityRank } from "../config/schema.js";
import { run, which } from "../util/exec.js";
import { githubRepoOf, verifyImage } from "../deps/verify.js";
import { log } from "../util/log.js";
import { fingerprint, normalizeSeverity, vectorOf } from "./normalize.js";

/** `levi scan --image`: what is in a built image, operating system included, with `trivy image`. */
interface TrivyJson {
  Metadata?: { RepoDigests?: string[]; ImageConfig?: { config?: { Labels?: Record<string, string> | null } } };
  Results?: Array<{
    Target?: string;
    Type?: string;
    Vulnerabilities?: Array<{
      VulnerabilityID?: string;
      PkgName?: string;
      InstalledVersion?: string;
      FixedVersion?: string;
      Severity?: string;
      PrimaryURL?: string;
      CVSS?: Record<string, { V3Vector?: string } | null>;
    }>;
    Secrets?: Array<{ RuleID?: string; Title?: string; Severity?: string }>;
  }>;
}

export const isImageRef = (s: string) => /^[a-z0-9][\w./:@-]*$/i.test(s) && s.length < 300;

/** Without tag and digest: the next build of the same image must be able to close today's findings. */
export function imageName(ref: string): string {
  const noDigest = ref.split("@")[0]!;
  const slash = noDigest.lastIndexOf("/");
  const colon = noDigest.indexOf(":", slash + 1);
  return colon < 0 ? noDigest : noDigest.slice(0, colon);
}

export function parseTrivyImage(json: TrivyJson, name: string): { findings: Finding[]; unfixed: number } {
  const tool = `trivy-image:${name}`;
  const base = { tool, scannerSeverity: undefined as unknown as Severity, asvs: ["V15"], absorbed: [] as string[] };
  // One finding per package: an image can have forty CVEs in one library with one fix.
  const groups = new Map<string, { target: string; pkg: string; version: string; ids: string[]; fixed: Set<string>; severity: Severity; url?: string; worst: string; cvss: string[] }>();
  const findings: Finding[] = [];
  let unfixed = 0;
  for (const r of json.Results ?? []) {
    for (const v of r.Vulnerabilities ?? []) {
      if (!v.VulnerabilityID || !v.PkgName) continue;
      if (!v.FixedVersion) {
        unfixed++;
        continue;
      }
      const severity = normalizeSeverity(v.Severity);
      const target = r.Target ?? "";
      const key = `${r.Type}:${v.PkgName}@${v.InstalledVersion}`;
      const g = groups.get(key) ?? { target, pkg: v.PkgName, version: v.InstalledVersion ?? "?", ids: [], fixed: new Set<string>(), severity, url: v.PrimaryURL, worst: v.VulnerabilityID, cvss: [] };
      if (severityRank(severity) > severityRank(g.severity)) Object.assign(g, { severity, url: v.PrimaryURL, worst: v.VulnerabilityID });
      if (!g.ids.includes(v.VulnerabilityID)) g.ids.push(v.VulnerabilityID);
      g.fixed.add(v.FixedVersion);
      g.cvss.push(...Object.values(v.CVSS ?? {}).flatMap((c) => c?.V3Vector ?? []));
      groups.set(key, g);
    }
    for (const s of r.Secrets ?? []) {
      const severity = normalizeSeverity(s.Severity);
      const where = r.Target ?? "?";
      // Trivy's match is left out on purpose: it can show part of the secret.
      findings.push({
        ...base,
        fingerprint: fingerprint({ tool, ruleId: s.RuleID ?? "secret", snippet: where }),
        ruleId: s.RuleID ?? "secret",
        category: "secret",
        title: `Secret in image ${name}: ${s.Title ?? s.RuleID ?? "unknown kind"}`,
        message: `${where} in the image contains what looks like a credential. Everyone who can pull the image can read it, also when a later layer deletes the file. Rotate it, and pass it at run time or as a build secret.`,
        severity,
        scannerSeverity: severity,
        fixedVersions: [],
        cwe: ["CWE-798"],
        owaspTop10: ["A07"],
      });
    }
  }
  for (const [key, g] of groups) {
    const publishedCvss = vectorOf(g.cvss, NaN);
    findings.push({
      ...base,
      // The version is left out: an update that does not fix it is still the same problem.
      fingerprint: fingerprint({ tool, ruleId: "image.vulnerable-package", snippet: key.replace(/@[^@]*$/, "") }),
      ruleId: "image.vulnerable-package",
      category: "image.vulnerable-package",
      title: `${g.pkg} ${g.version} in image ${name}: ${g.worst}${g.ids.length > 1 ? ` and ${g.ids.length - 1} more` : ""}`,
      message: `${g.ids.join(", ")}. Fixed in ${[...g.fixed].join(", ")}. Found in ${g.target}. Rebuild on a newer base image, or update the package in the Dockerfile.`,
      severity: g.severity,
      scannerSeverity: g.severity,
      fixedVersions: [...g.fixed],
      cwe: ["CWE-1395"],
      owaspTop10: ["A03"],
      helpUri: g.url,
      ...(publishedCvss ? { publishedCvss } : {}),
    });
  }
  findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.title.localeCompare(b.title));
  return { findings, unfixed };
}

/**
 * Did the repository that the image names really build it? The label is only a claim, so what is
 * reported is the repository in the verified certificate. Asks GitHub about the image's digest.
 */
export async function imageAttestation(json: TrivyJson, name: string): Promise<{ findings: Finding[]; tools: string[] }> {
  const claimed = json.Metadata?.ImageConfig?.config?.Labels?.["org.opencontainers.image.source"];
  const repo = /^(https:\/\/|git@|git\+https:\/\/)github\.com[/:]/.test(claimed ?? "") ? githubRepoOf(claimed) : undefined;
  const digest = json.Metadata?.RepoDigests?.find((d) => imageName(d) === name) ?? json.Metadata?.RepoDigests?.[0];
  if (!repo || !digest) {
    log.info(`  image ${name}: ${digest ? "names no GitHub repository as its source" : "not from a registry"}, so there is no attestation to check`);
    return { findings: [], tools: [] };
  }
  const a = await verifyImage(digest, repo);
  const tool = `image-attestation:${name}`;
  if (a.attestation === "verified") log.info(`  image ${name}: attestation verified, built by ${a.workflow ?? a.repository}`);
  else if (a.attestation === "none") log.info(`  image ${name}: says it comes from ${repo}, but there is no attestation that proves it`);
  else if (a.attestation === "unchecked") log.info(`  image ${name}: attestation not checked (${a.detail})`);
  if (a.attestation !== "failed") return { findings: [], tools: a.attestation === "unchecked" ? [] : [tool] };
  return {
    tools: [tool],
    findings: [
      {
        fingerprint: fingerprint({ tool, ruleId: "image.attestation-invalid", snippet: name }),
        tool,
        ruleId: "image.attestation-invalid",
        category: "image.attestation-invalid",
        title: `The attestation of image ${name} does not hold`,
        message: `The image says it was built from ${repo}, and it has an attestation, but that does not verify for this image and repository (${a.detail ?? "gh refused it"}). Do not use the image until its publisher explains this.`,
        severity: "high",
        scannerSeverity: "high",
        fixedVersions: [],
        cwe: ["CWE-347"],
        owaspTop10: ["A08"],
        asvs: ["V15"],
        absorbed: [],
      },
    ],
  };
}

/** `ref`: a name as for `docker pull`, or a file made by `docker save`. */
export async function runTrivyImage(root: string, ref: string, out: string, index: number): Promise<{ findings: Finding[]; note?: string; tools: string[] }> {
  const skip = (note: string) => ({ findings: [], note, tools: [] });
  if (!(await which("trivy"))) return skip("trivy not on PATH (levi setup trivy)");
  const archive = /\.tar(\.gz)?$/.test(ref) ? path.resolve(root, ref) : null;
  if (archive ? !existsSync(archive) : !isImageRef(ref)) return skip(archive ? `no such file: ${ref}` : "not an image name");
  const name = archive ? path.basename(ref) : imageName(ref);
  const file = path.join(out, `image-${index}.json`);
  const r = await run("trivy", ["image", "--quiet", "--format", "json", "--scanners", "vuln,secret", "--output", file, ...(archive ? ["--input", archive] : [ref])], {
    cwd: out,
    timeoutMs: 20 * 60_000,
  });
  let json: TrivyJson | null = null;
  try {
    if (r.exitCode === 0) json = JSON.parse(readFileSync(file, "utf8")) as TrivyJson;
  } catch {
    /* reported below */
  }
  if (!json) return skip(`trivy could not scan it (exit ${r.exitCode}): ${r.stderr.trim().split("\n").at(-1)?.slice(0, 250) ?? ""}`);
  const { findings, unfixed } = parseTrivyImage(json, name);
  if (unfixed) log.info(`  image ${name}: ${unfixed} known vulnerabilities have no fixed version yet; they are not recorded`);
  const att = await imageAttestation(json, name);
  return { findings: [...findings, ...att.findings], tools: [`trivy-image:${name}`, ...att.tools] };
}
