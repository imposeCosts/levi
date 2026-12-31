import { createHash } from "node:crypto";
import {
  chmodSync,
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statfsSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { readZip } from "../deps/archive.js";
import { run, which } from "../util/exec.js";

/**
 * Installing levi's external tools from their GitHub releases, with the same
 * rules levi applies to dependency updates:
 *  - cooldown: only releases published at least N days ago (default 7);
 *  - stable only: no drafts or pre-releases;
 *  - verified: the download's SHA-256 must match GitHub's asset digest or the
 *    release's checksums file, and a cosign signature is checked when the
 *    release ships one and cosign is installed;
 *  - no shell pipes, no install scripts: the binary is placed under
 *    ~/.local/share/levi/tools/<tool>/<tag>/ and linked from ~/.local/bin.
 */

export type OsName = "linux" | "darwin";
export type ArchName = "x64" | "arm64";
export interface Platform {
  os: OsName;
  arch: ArchName;
}

export interface ToolSpec {
  name: string;
  bin: string;
  repo: string;
  role: string;
  /** Does this release asset hold the binary for the platform? */
  asset: (name: string, p: Platform) => boolean;
  /** raw = the asset is the binary; tar.gz = extract `bin` from it; bundle, zip = a program that needs all files of its archive; data = the file `bin` from a zip, not a program. */
  kind: "raw" | "tar.gz" | "bundle" | "zip" | "data";
  /** Installed only when it is ticked or named: big, and off by default in levi. */
  optional?: boolean;
  /** Other programs in the archive to link (kind zip). */
  also?: string[];
  /** Oldest Java it runs on. */
  java?: number;
  /** The releases must carry a build attestation of this repository: checked when gh is installed. */
  attested?: boolean;
  /** Of use on this system only. */
  only?: OsName;
}

const isArchive = (n: string) => /\.(tar\.gz|tgz|zip|sig|cert|pem|sbom|json|txt|sha256|asc|deb|rpm|apk|pkg|msi)$/i.test(n);

export const TOOLS: ToolSpec[] = [
  {
    name: "opengrep",
    bin: "opengrep",
    repo: "opengrep/opengrep",
    role: "SAST (preferred over semgrep)",
    kind: "raw",
    asset: (n, p) => n === `opengrep_${p.os === "darwin" ? "osx" : "linux"}_${p.arch === "x64" ? "x86" : p.os === "darwin" ? "arm64" : "aarch64"}`,
  },
  {
    name: "gitleaks",
    bin: "gitleaks",
    repo: "gitleaks/gitleaks",
    role: "secrets",
    kind: "tar.gz",
    asset: (n, p) => new RegExp(`^gitleaks_[\\d.]+_${p.os}_${p.arch}\\.tar\\.gz$`).test(n),
  },
  {
    name: "osv-scanner",
    bin: "osv-scanner",
    repo: "google/osv-scanner",
    role: "vulnerable dependencies",
    kind: "raw",
    asset: (n, p) => n === `osv-scanner_${p.os}_${p.arch === "x64" ? "amd64" : "arm64"}`,
  },
  {
    name: "trivy",
    bin: "trivy",
    repo: "aquasecurity/trivy",
    role: "IaC misconfiguration",
    kind: "tar.gz",
    asset: (n, p) => new RegExp(`^trivy_[\\d.]+_${p.os === "darwin" ? "macOS" : "Linux"}-${p.arch === "x64" ? "64bit" : "ARM64"}\\.tar\\.gz$`).test(n),
  },
  {
    name: "zizmor",
    bin: "zizmor",
    repo: "zizmorcore/zizmor",
    role: "GitHub Actions security",
    kind: "tar.gz",
    asset: (n, p) => new RegExp(`^zizmor-${p.arch === "x64" ? "x86_64" : "aarch64"}-${p.os === "darwin" ? "apple-darwin" : "unknown-linux-gnu"}\\.tar\\.gz$`).test(n),
  },
  {
    name: "codegraph",
    bin: "codegraph",
    repo: "colbymchenry/codegraph",
    role: "code index for agents (Linux only: levi runs it in bubblewrap)",
    kind: "bundle",
    attested: true,
    only: "linux",
    asset: (n, p) => p.os === "linux" && n === `codegraph-linux-${p.arch}.tar.gz`,
  },
  {
    name: "yara-x",
    bin: "yr",
    repo: "VirusTotal/yara-x",
    role: "known malware in packages",
    kind: "tar.gz",
    asset: (n, p) => new RegExp(`^yara-x-v[\\d.]+-${p.arch === "x64" ? "x86_64" : "aarch64"}-${p.os === "darwin" ? "apple-darwin" : "unknown-linux-gnu"}\\.tar\\.gz$`).test(n),
  },
  {
    name: "yara-rules",
    bin: "yara-rules-core.yar",
    repo: "YARAHQ/yara-forge",
    role: "rules for yara-x, new every week",
    kind: "data",
    asset: (n) => n === "yara-forge-rules-core.zip",
  },
  {
    name: "joern",
    bin: "joern",
    also: ["joern-parse"],
    repo: "joernio/joern",
    role: "data flow for agents (Linux only: levi runs it in bubblewrap)",
    kind: "zip",
    only: "linux",
    optional: true,
    java: 21,
    asset: (n, p) => p.os === "linux" && n === `joern-cli-linux-${p.arch === "x64" ? "x86_64" : "arm64"}.zip`,
  },
];

export function currentPlatform(): Platform {
  const o = process.platform;
  const a = process.arch;
  if (o !== "linux" && o !== "darwin") throw new Error(`levi setup supports Linux and macOS, not ${o}`);
  if (a !== "x64" && a !== "arm64") throw new Error(`levi setup supports x64 and arm64, not ${a}`);
  return { os: o, arch: a };
}

// ---------------------------------------------------------------------------
// Release selection
// ---------------------------------------------------------------------------

export interface ReleaseAsset {
  name: string;
  browser_download_url: string;
  size: number;
  /** "sha256:<hex>", set by GitHub for assets uploaded since mid-2025. */
  digest?: string | null;
}

export interface Release {
  tag_name: string;
  draft: boolean;
  prerelease: boolean;
  published_at: string | null;
  assets: ReleaseAsset[];
}

export interface Pick {
  tool: ToolSpec;
  release: Release;
  asset: ReleaseAsset;
  ageDays: number;
  /** Newer stable releases skipped because of the cooldown. */
  skippedNewer: string[];
}

/** The version of a tool that levi installed, or null: not here, or installed in another way. */
export async function ownVersion(tool: ToolSpec): Promise<string | null> {
  if (tool.kind === "data") return dataVersions(tool)[0] ?? null;
  const at = await which(tool.bin);
  try {
    const rel = path.relative(realpathSync(path.join(toolsHome(), tool.name)), realpathSync(at ?? ""));
    return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel.split(path.sep)[0]! : null;
  } catch {
    return null;
  }
}

/** Whether `have` is as new as the release picked: with a longer cooldown than last time it can be newer. */
export function isCurrent(have: string, p: Pick, releases: Release[]): boolean {
  const mine = releases.find((r) => r.tag_name === have)?.published_at;
  return have === p.release.tag_name || (!!mine && Date.parse(mine) >= Date.parse(p.release.published_at!));
}

/** Newest stable release at least `minAgeDays` old that has a binary for the platform. */
export function pickRelease(tool: ToolSpec, releases: Release[], p: Platform, minAgeDays: number, now = new Date()): Pick | { error: string } {
  const stable = releases.filter((r) => !r.draft && !r.prerelease && r.published_at).sort((a, b) => Date.parse(b.published_at!) - Date.parse(a.published_at!));
  const skippedNewer: string[] = [];
  for (const r of stable) {
    const ageDays = (now.getTime() - Date.parse(r.published_at!)) / 86_400_000;
    if (ageDays < minAgeDays) {
      skippedNewer.push(r.tag_name);
      continue;
    }
    const asset = r.assets.find((a) => tool.asset(a.name, p) && (tool.kind !== "raw" || !isArchive(a.name)));
    if (asset) return { tool, release: r, asset, ageDays, skippedNewer };
  }
  if (stable.length === 0) return { error: "no stable releases found" };
  return { error: `no release at least ${minAgeDays} days old has a ${p.os}/${p.arch} binary` };
}

export async function fetchReleases(repo: string): Promise<Release[]> {
  // gh uses the user's own GitHub login (higher rate limit); plain HTTPS otherwise.
  if (await which("gh")) {
    const r = await run("gh", ["api", "-X", "GET", `repos/${repo}/releases`, "-f", "per_page=40"], {
      timeoutMs: 60_000,
      keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"],
    });
    if (r.exitCode === 0) return JSON.parse(r.stdout) as Release[];
  }
  const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=40`, {
    headers: { accept: "application/vnd.github+json", "user-agent": "levi-setup" },
  });
  if (!res.ok) throw new Error(`GitHub API ${res.status} for ${repo} releases${res.status === 403 ? " (rate limited: run `gh auth login`)" : ""}`);
  return (await res.json()) as Release[];
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

export const sha256 = (buf: Buffer) => createHash("sha256").update(buf).digest("hex");

/** Expected SHA-256 for an asset from a checksums file ("<hex>  <name>" lines). */
export function checksumFromFile(text: string, assetName: string): string | null {
  for (const line of text.split("\n")) {
    const m = /^([0-9a-f]{64})\s+\*?(\S+)$/i.exec(line.trim());
    if (m && path.basename(m[2]!) === assetName) return m[1]!.toLowerCase();
  }
  return null;
}

/** Scanner releases are tens of MB; anything far bigger is not what we asked for. */
export const MAX_DOWNLOAD = 400 * 1024 * 1024;
/** Joern is 1.8 GB. */
const MAX_ZIP = 4 * 1024 ** 3;
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;

async function download(url: string, maxBytes = MAX_DOWNLOAD): Promise<Buffer> {
  const res = await fetch(url, { headers: { "user-agent": "levi-setup" }, redirect: "follow", signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`download failed (${res.status}): ${url}`);
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (declared > maxBytes) throw new Error(`download too large (${declared} bytes, limit ${maxBytes}): ${url}`);
  if (!res.body) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    total += chunk.length;
    if (total > maxBytes) throw new Error(`download exceeded ${maxBytes} bytes: ${url}`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/** A release tag goes into a directory name: plain version characters only. */
export const SAFE_TAG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** Where the expected hash comes from, before anything is downloaded. */
export function hashSource(pick: Pick): { kind: "digest"; hex: string } | { kind: "checksums"; asset: ReleaseAsset } | null {
  const d = pick.asset.digest;
  if (d && /^sha256:[0-9a-f]{64}$/i.test(d)) return { kind: "digest", hex: d.slice(7).toLowerCase() };
  const sums = pick.release.assets.find((a) => /(checksums?|sha256sums?)(\.txt)?$/i.test(a.name) && !/\.(sig|pem|cert|asc)$/.test(a.name));
  return sums ? { kind: "checksums", asset: sums } : null;
}

export interface InstallResult {
  tool: string;
  version: string;
  path: string;
  link?: string;
  sha256: string;
  verifiedBy: string[];
  warnings: string[];
}

export function toolsHome(): string {
  return path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share"), "levi", "tools");
}
/** Versions of a tool of kind "data" that are here, newest first. */
export function dataVersions(tool: ToolSpec): string[] {
  try {
    const home = path.join(toolsHome(), tool.name);
    return readdirSync(home)
      .filter((v) => existsSync(path.join(home, v, tool.bin)))
      .sort()
      .reverse();
  } catch {
    return [];
  }
}
/** The installed YARA rules. */
export function yaraRules(): string | null {
  const tool = TOOLS.find((t) => t.name === "yara-rules")!;
  const v = dataVersions(tool)[0];
  return v ? path.join(toolsHome(), tool.name, v, tool.bin) : null;
}
export function binDir(): string {
  return path.join(os.homedir(), ".local", "bin");
}

/** Link from ~/.local/bin unless something that isn't ours is already there. */
function link(bin: string, target: string, warnings: string[]): string | undefined {
  const at = path.join(binDir(), bin);
  mkdirSync(binDir(), { recursive: true });
  let existing: string | null = null;
  try {
    existing = lstatSync(at).isSymbolicLink() ? readlinkSync(at) : "file";
  } catch {
    existing = null;
  }
  if (existing !== null && !existing.startsWith(toolsHome())) {
    warnings.push(`${at} already exists and was not installed by levi; left it alone (new binary: ${target})`);
    return undefined;
  }
  if (existing !== null) rmSync(at);
  symlinkSync(target, at);
  if (!(process.env.PATH ?? "").split(path.delimiter).includes(binDir()) && !warnings.some((w) => w.includes("is not on your PATH"))) {
    warnings.push(`${binDir()} is not on your PATH: add  export PATH="$HOME/.local/bin:$PATH"  to your shell profile`);
  }
  return at;
}

/** Straight to a file, for what is too big for memory. Returns its SHA-256. */
async function downloadTo(url: string, file: string, maxBytes: number): Promise<string> {
  const res = await fetch(url, { headers: { "user-agent": "levi-setup" }, redirect: "follow", signal: AbortSignal.timeout(6 * DOWNLOAD_TIMEOUT_MS) });
  if (!res.ok || !res.body) throw new Error(`download failed (${res.status}): ${url}`);
  const hash = createHash("sha256");
  let total = 0;
  const check = new Transform({
    transform(chunk: Buffer, _enc, done) {
      total += chunk.length;
      if (total > maxBytes) return done(new Error(`download exceeded ${maxBytes} bytes: ${url}`));
      hash.update(chunk);
      done(null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(res.body as never), check, createWriteStream(file, { flags: "wx" }));
  return hash.digest("hex");
}

/** Why a tool of kind "zip" cannot be installed here: asked before a download of gigabytes. */
export async function zipBlocked(tool: ToolSpec, asset: ReleaseAsset): Promise<string | null> {
  if (!(await which("unzip"))) return "it needs unzip: install it first";
  if (tool.java) {
    const v = (await which("java")) ? await run("java", ["-version"], { timeoutMs: 30_000 }) : null;
    // RegExp.exec, not a command.
    // nosemgrep: child-process-injection
    const major = Number(/version "(\d+)/.exec(`${v?.stderr}${v?.stdout}`)?.[1] ?? 0);
    if (major < tool.java) return `it needs Java ${tool.java} or newer (${major ? `found ${major}` : "found none"}), e.g. \`sudo apt install openjdk-${tool.java}-jre-headless\``;
  }
  if (asset.size > MAX_ZIP) return `the download is larger than ${MAX_ZIP / 1024 ** 3} GB`;
  mkdirSync(toolsHome(), { recursive: true });
  const fs = statfsSync(toolsHome());
  const need = asset.size * 2.5;
  return fs.bavail * fs.bsize < need ? `it needs ${(need / 1e9).toFixed(1)} GB of free space in ${toolsHome()} while it installs` : null;
}

async function installZip(pick: Pick): Promise<InstallResult> {
  const { tool, release, asset } = pick;
  const warnings: string[] = [];
  if (!SAFE_TAG.test(release.tag_name)) throw new Error(`${tool.name}: refusing release tag ${JSON.stringify(release.tag_name)} (unexpected characters)`);
  const src = hashSource(pick);
  if (src?.kind !== "digest") throw new Error(`${tool.name} ${release.tag_name}: GitHub gives no digest for ${asset.name}; refusing an unverifiable download`);
  const why = await zipBlocked(tool, asset);
  if (why) throw new Error(`${tool.name}: ${why}`);
  const home = path.join(toolsHome(), tool.name);
  mkdirSync(home, { recursive: true });
  const work = mkdtempSync(path.join(home, "new-"));
  const fail = (what: string): never => {
    throw new Error(`${tool.name}: ${asset.name} ${what}; nothing installed`);
  };
  try {
    const dl = path.join(work, "download.zip");
    const actual = await downloadTo(asset.browser_download_url, dl, Math.min(MAX_ZIP, asset.size + 1024));
    if (actual !== src.hex) throw new Error(`${tool.name}: SHA-256 mismatch for ${asset.name} (expected ${src.hex}, got ${actual}); nothing installed`);
    const names = (await run("unzip", ["-Z1", dl], { timeoutMs: 120_000 })).stdout.split("\n").filter(Boolean);
    const modes = (await run("unzip", ["-Z", "-s", dl], { timeoutMs: 120_000 })).stdout.split("\n").filter((l) => /^\S{10}\s+\d+\.\d+\s/.test(l));
    if (!names.length || modes.length !== names.length) fail("is not a readable archive");
    // Files and directories only: a link could make a later entry write somewhere else.
    // "?" is an entry without a type, as in all of Joern's: unzip makes a file or a directory of it.
    if (modes.some((l) => !/^[-d?]/.test(l))) fail("holds links or devices");
    if (names.some((n) => n.startsWith("/") || n.includes("\\") || n.split("/").includes(".."))) fail("holds a path that leads out of it");
    const bins = [tool.bin, ...(tool.also ?? [])].map((b) => names.find((n) => n.split("/").length <= 2 && path.basename(n) === b && !n.endsWith("/")) ?? fail(`has no ${b}`));
    const x = await run("unzip", ["-q", dl, "-d", path.join(work, "x")], { timeoutMs: 15 * 60_000 });
    if (x.exitCode !== 0) fail(`could not be unpacked: ${x.stderr.slice(-300)}`);
    // And look at what really came out.
    if (readdirSync(path.join(work, "x"), { recursive: true, withFileTypes: true }).some((e) => !e.isFile() && !e.isDirectory())) fail("holds links or devices");
    const dir = path.join(home, release.tag_name);
    rmSync(dir, { recursive: true, force: true });
    renameSync(path.join(work, "x"), dir);
    const links = bins.map((b) => {
      chmodSync(path.join(dir, b), 0o755);
      return link(path.basename(b), path.join(dir, b), warnings);
    });
    // Gigabytes each: older versions that levi unpacked go, unless a link of yours was left alone.
    if (links.every(Boolean))
      for (const d of readdirSync(home)) if (d !== release.tag_name && path.join(home, d) !== work && !d.startsWith("new-")) rmSync(path.join(home, d), { recursive: true, force: true });
    return { tool: tool.name, version: release.tag_name, path: path.join(dir, bins[0]!), link: links[0], sha256: actual, verifiedBy: ["sha256 (GitHub asset digest)"], warnings };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

export async function installPick(pick: Pick, opts: { requireSignature: boolean }): Promise<InstallResult> {
  const { tool, release, asset } = pick;
  if (tool.kind === "zip") {
    if (opts.requireSignature) throw new Error(`${tool.name}: --require-signatures, but this release has no cosign signature`);
    return installZip(pick);
  }
  const verifiedBy: string[] = [];
  const warnings: string[] = [];

  const src = hashSource(pick);
  if (!src) throw new Error(`${tool.name} ${release.tag_name}: the release publishes no digest or checksums file; refusing an unverifiable download`);
  let expected: string;
  if (src.kind === "digest") {
    expected = src.hex;
    verifiedBy.push("sha256 (GitHub asset digest)");
  } else {
    const hex = checksumFromFile((await download(src.asset.browser_download_url)).toString("utf8"), asset.name);
    if (!hex) throw new Error(`${tool.name}: ${asset.name} is not listed in ${src.asset.name}`);
    expected = hex;
    verifiedBy.push(`sha256 (${src.asset.name})`);
  }

  const data = await download(asset.browser_download_url);
  const actual = sha256(data);
  if (actual !== expected) throw new Error(`${tool.name}: SHA-256 mismatch for ${asset.name} (expected ${expected}, got ${actual}); nothing installed`);

  if (!SAFE_TAG.test(release.tag_name)) throw new Error(`${tool.name}: refusing release tag ${JSON.stringify(release.tag_name)} (unexpected characters)`);
  const dir = path.join(toolsHome(), tool.name, release.tag_name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const dl = path.join(dir, asset.name);
  writeFileSync(dl, data);

  // Cosign: opengrep ships <asset>.sig + <asset>.cert signed by its release workflow.
  const sig = release.assets.find((a) => a.name === `${asset.name}.sig`);
  const cert = release.assets.find((a) => a.name === `${asset.name}.cert` || a.name === `${asset.name}.pem`);
  if (sig && cert && (await which("cosign"))) {
    writeFileSync(`${dl}.sig`, await download(sig.browser_download_url));
    writeFileSync(`${dl}.cert`, await download(cert.browser_download_url));
    const v = await run(
      "cosign",
      [
        "verify-blob",
        "--cert",
        `${dl}.cert`,
        "--signature",
        `${dl}.sig`,
        "--certificate-identity-regexp",
        `^https://github\\.com/${tool.repo.replace(/[.]/g, "\\.")}/`,
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        dl,
      ],
      { timeoutMs: 120_000 },
    );
    if (v.exitCode !== 0) {
      rmSync(dir, { recursive: true, force: true });
      throw new Error(`${tool.name}: cosign signature verification FAILED; nothing installed\n${v.stderr.slice(-600)}`);
    }
    verifiedBy.push("cosign signature");
  } else if (opts.requireSignature) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`${tool.name}: --require-signatures, but ${sig && cert ? "cosign is not installed" : "this release has no per-binary cosign signature"}`);
  } else if (sig && cert) {
    warnings.push("install cosign to also verify the release signature");
  }

  if (tool.attested && (await which("gh"))) {
    const v = await run("gh", ["attestation", "verify", dl, "--repo", tool.repo], { timeoutMs: 120_000, keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"] });
    if (v.exitCode === 0) verifiedBy.push("build attestation");
    // Without a login gh cannot ask. Only an answer that it does not hold stops the installation.
    else if (/auth login|not logged in|GH_TOKEN|rate limit|error connecting|timeout/i.test(v.stderr) || v.timedOut) warnings.push("the build attestation could not be checked: run `gh auth login`");
    else {
      rmSync(dir, { recursive: true, force: true });
      throw new Error(`${tool.name}: the build attestation does not hold; nothing installed\n${v.stderr.slice(-400)}`);
    }
  }

  if (tool.kind === "data") {
    const home = path.dirname(dir);
    let body: Buffer | undefined;
    try {
      body = [...readZip(data)].find(([n]) => path.posix.basename(n) === tool.bin)?.[1];
    } finally {
      if (!body?.length) rmSync(dir, { recursive: true, force: true });
    }
    if (!body?.length) throw new Error(`${tool.name}: ${tool.bin} not found in ${asset.name}; nothing installed`);
    const file = path.join(dir, tool.bin);
    writeFileSync(file, body);
    rmSync(dl, { force: true });
    // Older versions that levi put here are of no more use.
    for (const v of dataVersions(tool)) if (v !== release.tag_name) rmSync(path.join(home, v), { recursive: true, force: true });
    return { tool: tool.name, version: release.tag_name, path: file, sha256: actual, verifiedBy, warnings };
  }

  let binPath = path.join(dir, tool.bin);
  if (tool.kind === "bundle") {
    const fail = (why: string): never => {
      rmSync(dir, { recursive: true, force: true });
      throw new Error(`${tool.name}: ${asset.name} ${why}; nothing installed`);
    };
    const list = await run("tar", ["-tzvf", dl], { timeoutMs: 120_000 });
    const entries = list.stdout.split("\n").filter(Boolean);
    if (list.exitCode !== 0 || !entries.length) fail("is not a readable archive");
    // Files and directories only: a link could make a later entry write somewhere else.
    if (entries.some((e) => !/^[-d]/.test(e))) fail("holds links or devices");
    const names = (await run("tar", ["-tzf", dl], { timeoutMs: 120_000 })).stdout.split("\n").filter(Boolean);
    if (names.some((n) => n.startsWith("/") || n.split("/").includes(".."))) fail("holds a path that leads out of it");
    const member = names.find((n) => n.split("/").length <= 3 && path.basename(n) === tool.bin && path.basename(path.dirname(n)) === "bin" && !n.endsWith("/")) ?? fail(`has no bin/${tool.bin}`);
    const x = await run("tar", ["-xzf", dl, "-C", dir, "--no-same-owner"], { timeoutMs: 300_000 });
    if (x.exitCode !== 0) fail(`could not be extracted: ${x.stderr.slice(-300)}`);
    binPath = path.join(dir, member);
    rmSync(dl, { force: true });
  } else if (tool.kind === "tar.gz") {
    // Extract only the binary, wherever it sits in the archive.
    const list = await run("tar", ["-tzf", dl], { timeoutMs: 120_000 });
    const member = list.stdout.split("\n").find((m) => path.basename(m) === tool.bin && !m.endsWith("/"));
    if (!member || member.includes("..")) throw new Error(`${tool.name}: ${tool.bin} not found in ${asset.name}`);
    const x = await run("tar", ["-xzf", dl, "-C", dir, member], { timeoutMs: 120_000 });
    if (x.exitCode !== 0) throw new Error(`${tool.name}: extracting ${asset.name} failed: ${x.stderr.slice(-300)}`);
    binPath = path.join(dir, member);
    rmSync(dl, { force: true });
    // The member must be a plain file: a symlink or device could point anywhere.
    const st = lstatSync(binPath);
    if (!st.isFile() || st.isSymbolicLink()) {
      rmSync(dir, { recursive: true, force: true });
      throw new Error(`${tool.name}: ${member} in ${asset.name} is not a regular file; nothing installed`);
    }
  } else {
    renameSync(dl, binPath);
  }
  chmodSync(binPath, 0o755);

  const check = await run(binPath, ["--version"], { timeoutMs: 60_000 });
  if (check.exitCode !== 0 && !check.stdout && !check.stderr) warnings.push(`${tool.bin} --version did not run cleanly`);

  const linked = link(tool.bin, binPath, warnings);
  return { tool: tool.name, version: release.tag_name, path: binPath, link: linked, sha256: actual, verifiedBy, warnings };
}
