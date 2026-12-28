import { run, which } from "../util/exec.js";
import { ECOSYSTEMS, type PackageRef, toPurl } from "./ecosystems.js";

export const UA = "levi/0.1 (dependency supply-chain gate)";
const TIMEOUT_MS = 20_000;

export async function fetchJson<T = unknown>(url: string, init: RequestInit = {}): Promise<{ status: number; data?: T; text?: string }> {
  const res = await fetch(url, {
    ...init,
    headers: { "user-agent": UA, accept: "application/json", ...(init.headers as Record<string, string> | undefined) },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await res.text();
  if (!res.ok) return { status: res.status, text: text.slice(0, 500) };
  try {
    return { status: res.status, data: JSON.parse(text) as T };
  } catch {
    return { status: res.status, text };
  }
}

type Result<T> = ({ ok: true } & T) | { ok: false; error: string; skipped?: boolean };

const fail = (error: string, skipped = false) => ({ ok: false as const, error, skipped });

// ---------------------------------------------------------------------------
// OSV: known vulnerabilities and MAL-* malicious-package advisories
// ---------------------------------------------------------------------------

export type OsvResult = Result<{ ids: string[]; malicious: string[] }>;

export async function osvLookup(p: PackageRef): Promise<OsvResult> {
  try {
    const r = await fetchJson<{ vulns?: Array<{ id: string; aliases?: string[] }> }>("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ package: { name: p.name, ecosystem: ECOSYSTEMS[p.ecosystem].osv }, version: p.version }),
    });
    if (r.status !== 200) return fail(`OSV HTTP ${r.status}`);
    const ids = (r.data?.vulns ?? []).map((v) => v.id);
    return { ok: true, ids, malicious: ids.filter((id) => id.startsWith("MAL-")) };
  } catch (e) {
    return fail(`OSV: ${(e as Error).message}`);
  }
}

// ---------------------------------------------------------------------------
// GitHub Advisory Database, malware advisories (via the user's gh login)
// ---------------------------------------------------------------------------

export type GhsaResult = Result<{ malware: Array<{ id: string; summary: string }> }>;

export async function ghsaMalware(p: PackageRef): Promise<GhsaResult> {
  const eco = ECOSYSTEMS[p.ecosystem].ghsa;
  if (!(await which("gh"))) return fail("gh not installed", true);
  const r = await run(
    "gh",
    ["api", "-X", "GET", "/advisories", "-f", "type=malware", "-f", `ecosystem=${eco}`, "-f", `affects=${p.name}@${p.version}`, "-f", "per_page=20"],
    { timeoutMs: TIMEOUT_MS, keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"] },
  );
  if (r.exitCode !== 0) return fail(`gh api: ${r.stderr.slice(0, 200)}`, /auth|login/i.test(r.stderr));
  try {
    const list = JSON.parse(r.stdout) as Array<{ ghsa_id: string; summary: string }>;
    return { ok: true, malware: list.map((a) => ({ id: a.ghsa_id, summary: a.summary })) };
  } catch (e) {
    return fail(`gh api JSON: ${(e as Error).message}`);
  }
}

// ---------------------------------------------------------------------------
// Socket.dev
//
// Uses POST /v0/purl (batchPackageFetch). Socket's docs mark this endpoint
// deprecated since 2026-01-05 without naming a replacement; it is isolated
// here so it can be swapped once the successor is confirmed.
// ---------------------------------------------------------------------------

export interface SocketAlert {
  key?: string;
  type: string;
  severity?: string;
  category?: string;
  action?: string;
}

export type SocketResult = Result<{ alerts: SocketAlert[]; score?: Record<string, number> }>;

export async function socketLookup(p: PackageRef): Promise<SocketResult> {
  const token = process.env.SOCKET_API_KEY ?? process.env.SOCKET_SECURITY_API_KEY;
  if (!token) return fail("SOCKET_API_KEY not set", true);
  try {
    const res = await fetch("https://api.socket.dev/v0/purl?alerts=true", {
      method: "POST",
      headers: {
        "user-agent": UA,
        "content-type": "application/json",
        accept: "application/x-ndjson, application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ components: [{ purl: toPurl(p) }] }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const text = await res.text();
    if (!res.ok) return fail(`Socket HTTP ${res.status}: ${text.slice(0, 200)}`);
    const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
    const objs = lines.flatMap((l) => {
      try {
        const o = JSON.parse(l);
        return Array.isArray(o) ? o : [o];
      } catch {
        return [];
      }
    });
    const artifact = objs.find((o) => !o._type && (o.name || o.alerts));
    const err = objs.find((o) => o._type === "purlError");
    if (!artifact) return fail(err ? `Socket purlError: ${JSON.stringify(err.value).slice(0, 200)}` : "Socket returned no artifact");
    const alerts: SocketAlert[] = (artifact.alerts ?? []).map((a: SocketAlert) => ({
      key: a.key,
      type: a.type,
      severity: a.severity,
      category: a.category,
      action: a.action,
    }));
    return { ok: true, alerts, score: artifact.score };
  } catch (e) {
    return fail(`Socket: ${(e as Error).message}`);
  }
}

// ---------------------------------------------------------------------------
// deps.dev: publish date, provenance/attestations, OpenSSF Scorecard
// ---------------------------------------------------------------------------

export type DepsDevResult = Result<{
  publishedAt?: string;
  deprecated?: boolean;
  provenance: boolean;
  sourceRepo?: string;
  /** Repository named in the provenance, as deps.dev read it. */
  provenanceRepo?: string;
  licenses?: string[];
  scorecard?: number;
}>;

export async function depsDevLookup(p: PackageRef): Promise<DepsDevResult> {
  const sys = ECOSYSTEMS[p.ecosystem].depsDev;
  if (!sys) return fail(`deps.dev does not cover ${p.ecosystem}`, true);
  const version = p.ecosystem === "go" && !p.version.startsWith("v") ? `v${p.version}` : p.version;
  try {
    const r = await fetchJson<{
      publishedAt?: string;
      isDeprecated?: boolean;
      slsaProvenances?: Array<{ sourceRepository?: string }>;
      attestations?: Array<{ sourceRepository?: string }>;
      licenses?: string[];
      relatedProjects?: Array<{ projectKey?: { id?: string }; relationType?: string }>;
    }>(`https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(p.name)}/versions/${encodeURIComponent(version)}`);
    if (r.status === 404) return fail("deps.dev: version not found");
    if (r.status !== 200 || !r.data) return fail(`deps.dev HTTP ${r.status}`);
    const d = r.data;
    const repo = d.relatedProjects?.find((x) => x.relationType === "SOURCE_REPO")?.projectKey?.id;
    let scorecard: number | undefined;
    if (repo) {
      const pr = await fetchJson<{ scorecard?: { overallScore?: number } }>(`https://api.deps.dev/v3/projects/${encodeURIComponent(repo)}`);
      scorecard = pr.data?.scorecard?.overallScore;
    }
    return {
      ok: true,
      publishedAt: d.publishedAt,
      deprecated: d.isDeprecated,
      provenance: (d.slsaProvenances?.length ?? 0) > 0 || (d.attestations?.length ?? 0) > 0,
      sourceRepo: repo,
      provenanceRepo: d.slsaProvenances?.[0]?.sourceRepository || d.attestations?.[0]?.sourceRepository || undefined,
      licenses: d.licenses,
      scorecard,
    };
  } catch (e) {
    return fail(`deps.dev: ${(e as Error).message}`);
  }
}

// ---------------------------------------------------------------------------
// Registries: publish time, and for npm install scripts + publisher changes
// ---------------------------------------------------------------------------

export type RegistryResult = Result<{
  publishedAt?: string;
  installScripts?: string[];
  previousInstallScripts?: string[];
  publisher?: string;
  previousPublisher?: string;
  maintainersAdded?: string[];
  /** Whatever this answer already says about the package's upkeep. */
  health?: Health;
}>;

export interface Health {
  /** Newest version, and when it was published. */
  latest?: string;
  latestAt?: string;
  /** People who can publish. Absent when the registry does not say, or an organisation owns it. */
  maintainers?: number;
  /** SPDX expression of this version. */
  license?: string;
}

/** Misspelled, invented by an agent, or private: the gate cannot tell which. */
export const NOT_PUBLIC = "not on the public registry";

const NPM_INSTALL_HOOKS = ["preinstall", "install", "postinstall"];

/** Go module proxy path escaping: uppercase letters become "!" + lowercase. */
const goEscape = (s: string) => s.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);

export async function registryLookup(p: PackageRef & { from?: string }): Promise<RegistryResult> {
  try {
    switch (p.ecosystem) {
      case "npm": {
        const name = p.name.startsWith("@") ? `@${encodeURIComponent(p.name.slice(1))}` : encodeURIComponent(p.name);
        const r = await fetchJson<{
          time?: Record<string, string>;
          "dist-tags"?: { latest?: string };
          maintainers?: unknown[];
          versions?: Record<string, { license?: string | { type?: string }; scripts?: Record<string, string>; _npmUser?: { name?: string }; maintainers?: Array<{ name: string }> }>;
        }>(`https://registry.npmjs.org/${name}`);
        if (r.status === 404) return fail(NOT_PUBLIC);
        if (r.status !== 200 || !r.data) return fail(`npm registry HTTP ${r.status}`);
        const v = r.data.versions?.[p.version];
        if (!v) return fail(`npm: version ${p.version} not found (unpublished?)`);
        const hooks = (x?: { scripts?: Record<string, string> }) => NPM_INSTALL_HOOKS.filter((h) => x?.scripts?.[h]);
        const prev = p.from ? r.data.versions?.[p.from] : undefined;
        const latest = r.data["dist-tags"]?.latest;
        const prevMaint = new Set((prev?.maintainers ?? []).map((m) => m.name));
        return {
          ok: true,
          publishedAt: r.data.time?.[p.version],
          installScripts: hooks(v),
          previousInstallScripts: prev ? hooks(prev) : undefined,
          publisher: v._npmUser?.name,
          previousPublisher: prev?._npmUser?.name,
          maintainersAdded: prev ? (v.maintainers ?? []).map((m) => m.name).filter((m) => !prevMaint.has(m)) : undefined,
          health: {
            latest,
            latestAt: latest && r.data.time?.[latest],
            maintainers: r.data.maintainers?.length,
            license: typeof v.license === "string" ? v.license : v.license?.type,
          },
        };
      }
      case "pypi": {
        const r = await fetchJson<{ urls?: Array<{ upload_time_iso_8601?: string }> }>(
          `https://pypi.org/pypi/${encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}/json`,
        );
        if (r.status === 404) return fail(NOT_PUBLIC);
        if (r.status !== 200 || !r.data) return fail(`PyPI HTTP ${r.status}`);
        const times = (r.data.urls ?? []).map((u) => u.upload_time_iso_8601).filter((t): t is string => !!t).sort((a, b) => (a < b ? -1 : 1));
        return { ok: true, publishedAt: times[0] };
      }
      case "go": {
        const v = p.version.startsWith("v") ? p.version : `v${p.version}`;
        const r = await fetchJson<{ Time?: string }>(`https://proxy.golang.org/${goEscape(p.name)}/@v/${goEscape(v)}.info`);
        if (r.status !== 200 || !r.data) return fail(`Go proxy HTTP ${r.status}`);
        return { ok: true, publishedAt: r.data.Time };
      }
      case "cargo": {
        type V = { version?: { created_at?: string; published_by?: { login?: string } | null; trustpub_data?: { provider?: string; repository?: string } | null } };
        const get = (v: string) => fetchJson<V>(`https://crates.io/api/v1/crates/${encodeURIComponent(p.name)}/${encodeURIComponent(v)}`);
        const [r, old] = await Promise.all([get(p.version), p.from ? get(p.from).catch(() => undefined) : undefined]);
        // A person, or since trusted publishing a pipeline.
        const by = (x?: V) => x?.version?.published_by?.login ?? (x?.version?.trustpub_data ? `${x.version.trustpub_data.provider ?? "a pipeline"}:${x.version.trustpub_data.repository ?? "?"}` : undefined);
        if (r.status === 404) return fail(NOT_PUBLIC);
        if (r.status !== 200 || !r.data) return fail(`crates.io HTTP ${r.status}`);
        return { ok: true, publishedAt: r.data.version?.created_at, publisher: by(r.data), previousPublisher: by(old?.data) };
      }
      case "rubygems": {
        const r = await fetchJson<{ created_at?: string }>(
          `https://rubygems.org/api/v2/rubygems/${encodeURIComponent(p.name)}/versions/${encodeURIComponent(p.version)}.json`,
        );
        if (r.status !== 200 || !r.data) return fail(`RubyGems HTTP ${r.status}`);
        return { ok: true, publishedAt: r.data.created_at };
      }
      case "packagist": {
        const r = await fetchJson<{ packages?: Record<string, Array<{ version?: string; time?: string }>> }>(
          `https://repo.packagist.org/p2/${p.name}.json`,
        );
        if (r.status !== 200 || !r.data) return fail(`Packagist HTTP ${r.status}`);
        const hit = r.data.packages?.[p.name]?.find((x) => x.version?.replace(/^v/, "") === p.version);
        return { ok: true, publishedAt: hit?.time };
      }
      default:
        return fail(`no registry lookup for ${p.ecosystem}; relying on deps.dev`, true);
    }
  } catch (e) {
    return fail(`registry: ${(e as Error).message}`);
  }
}
