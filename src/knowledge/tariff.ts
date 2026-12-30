import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { setTimeout as sleep } from "node:timers/promises";
import { loadUserConfigRaw } from "../config/user.js";
import type { PackageRef } from "../deps/ecosystems.js";
import { toPurl } from "../deps/ecosystems.js";
import { clip } from "../util/untrusted.js";
import { VERSION } from "../util/version.js";

/**
 * Tariff (imposeCosts/tariff): an open security knowledge server. OWASP (ASVS, Top 10s, Cheat
 * Sheets, WSTG, MASVS), MITRE CWE/CAPEC/ATT&CK, NIST 800-53/CSF/SSDF, policy templates, and
 * continuously updated CVE, CISA KEV, EPSS and OSV data.
 *
 * levi gives agents Tariff's MCP tools (as tariff_* tools in its own registry, so roles,
 * logging and untrusted-data wrapping apply) and asks its REST API for package facts in the
 * dependency gate.
 *
 * What goes to Tariff: search words, ids (CWE-89, CVE-…), and package names and versions.
 * Never code or file contents. The URL is a personal setting: LEVI_TARIFF_URL, or
 * knowledge.tariff.url in ~/.config/levi/config.yaml. A repository's own config cannot point
 * levi at a server, as that would tell the repo's author which packages and issues you look at.
 */

const UA = "levi/0.1 (security knowledge client)";
const TIMEOUT_MS = 20_000;
const CONNECT_TIMEOUT_MS = 3_000;
/** After a failure to reach Tariff, nothing waits on it again for this long. */
const RETRY_AFTER_MS = 60_000;
const MAX_RESPONSE = 1024 * 1024;
/** Over its rate limit, or busy, Tariff says when to come back: that is not an outage. */
const RATE_RETRIES = 3;
const RATE_WAIT_MS = 5_000;
const WAITING_MS = RATE_RETRIES * RATE_WAIT_MS;

/** fetch that waits as Retry-After asks, a few times. `attemptMs` limits each try, not the waiting. */
async function patientFetch(url: string | URL, init: RequestInit = {}, attemptMs?: number): Promise<Response> {
  for (let retry = 0; ; retry++) {
    const signals = [init.signal, attemptMs ? AbortSignal.timeout(attemptMs) : null].filter((x) => !!x);
    const res = await fetch(url, { ...init, ...(signals.length ? { signal: AbortSignal.any(signals) } : {}) });
    const after = res.headers.get("retry-after");
    if (!(res.status === 429 || (res.status === 503 && after)) || retry === RATE_RETRIES) return res;
    await res.body?.cancel();
    const seconds = after === null ? 1 : Number(after);
    await sleep(Math.min(RATE_WAIT_MS, Math.max(0, Number.isFinite(seconds) ? seconds * 1000 : 1000)), undefined, init.signal ? { signal: init.signal } : {});
  }
}
const rateLimited = (e: unknown) => e instanceof StreamableHTTPError && e.code === 429;

export interface TariffSettings {
  url: string;
  source: "env" | "user config";
}

const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|::1|[\w-]+\.localhost|host\.docker\.internal)$/i;

/** https anywhere; plain http only to this machine. Returns the base URL without a trailing slash. */
export function validTariffUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error(`Tariff URL is not a URL: ${raw}`);
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOCAL.test(u.hostname))) {
    throw new Error(`Tariff URL must be https (plain http only for localhost): ${u.origin}`);
  }
  if (u.username || u.password) throw new Error("Tariff URL must not contain credentials");
  // Accept the MCP endpoint too ("…/mcp"): levi needs the base.
  const base = `${u.origin}${u.pathname.replace(/\/+$/, "").replace(/\/mcp$/, "")}`;
  return base;
}

let cached: { value: TariffSettings | null } | undefined;

/** The configured Tariff server, or null when none is set (or it is turned off). */
export function tariffSettings(): TariffSettings | null {
  if (cached) return cached.value;
  let value: TariffSettings | null = null;
  try {
    const env = process.env.LEVI_TARIFF_URL?.trim();
    if (env === "off" || env === "0" || env === "false") value = null;
    else if (env) value = { url: validTariffUrl(env), source: "env" };
    else {
      const k = (loadUserConfigRaw() as { knowledge?: { tariff?: { url?: unknown; enabled?: unknown } } }).knowledge?.tariff;
      if (k && k.enabled !== false && typeof k.url === "string" && k.url) value = { url: validTariffUrl(k.url), source: "user config" };
    }
  } catch {
    value = null; // an invalid setting disables Tariff; `levi doctor` reports why
  }
  cached = { value };
  return value;
}

/** For tests and `levi doctor`: forget the cached settings. */
export function resetTariffSettings(): void {
  cached = undefined;
  void closeTariff();
  down = undefined;
  coverage = undefined;
}

export const tariffEnabled = () => tariffSettings() !== null;

// ---------------------------------------------------------------------------
// MCP: the agent tools pass through to Tariff's own tools (its text is already agent-shaped)
// ---------------------------------------------------------------------------

let client: Promise<Client> | undefined;
let transport: StreamableHTTPClientTransport | undefined;
let down: { since: number; why: string } | undefined;

/** Why Tariff was last found unreachable, while levi is still leaving it alone. */
export function tariffDown(): string | null {
  return down && Date.now() - down.since < RETRY_AFTER_MS ? down.why : null;
}
const markDown = (why: string) => (down = { since: Date.now(), why });

/** Drop the connection, aborting anything in flight, so it cannot keep levi running. */
export async function closeTariff(): Promise<void> {
  const t = transport;
  transport = undefined;
  client = undefined;
  await t?.close().catch(() => {});
}

export function connectTariff(base: string): Promise<Client> {
  const why = tariffDown();
  if (why) return Promise.reject(new Error(why));
  if (!client) {
    client = (async () => {
      const c = new Client({ name: "levi", version: VERSION });
      let connecting = true;
      const t = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
        requestInit: { headers: { "user-agent": UA } },
        fetch: (url, init) => patientFetch(url, init, connecting && init?.method === "POST" ? CONNECT_TIMEOUT_MS : undefined),
      });
      transport = t;
      try {
        await c.connect(t, { timeout: CONNECT_TIMEOUT_MS + WAITING_MS });
      } catch (e) {
        if (!rateLimited(e)) markDown((e as Error).message);
        await t.close().catch(() => {});
        throw e;
      }
      connecting = false;
      down = undefined;
      return c;
    })();
    client.catch(() => (client = undefined));
  }
  return client;
}

const RATE_LIMITED = "Tariff is over its rate limit. It is up: try again in a few seconds.";

/** Call one Tariff MCP tool and return its text. */
export async function tariffTool(name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const s = tariffSettings();
  if (!s) return { text: "Tariff is not configured (set LEVI_TARIFF_URL or knowledge.tariff.url in ~/.config/levi/config.yaml).", isError: true };
  let c: Client;
  try {
    c = await connectTariff(s.url);
  } catch (e) {
    if (rateLimited(e)) return { text: RATE_LIMITED, isError: true };
    return { text: `Tariff at ${s.url} is not reachable: ${(e as Error).message}`, isError: true };
  }
  try {
    const r = await c.callTool({ name, arguments: args }, undefined, { timeout: TIMEOUT_MS + WAITING_MS });
    const text = ((r.content as Array<{ type: string; text?: string }> | undefined) ?? [])
      .filter((x) => x.type === "text" && typeof x.text === "string")
      .map((x) => x.text)
      .join("\n");
    return { text: clip(text || "(empty result)", 24_000), isError: !!r.isError };
  } catch (e) {
    if (rateLimited(e)) return { text: RATE_LIMITED, isError: true };
    client = undefined; // reconnect next time
    return { text: `Tariff ${name} failed: ${(e as Error).message}`, isError: true };
  }
}

// ---------------------------------------------------------------------------
// REST: structured facts for the dependency gate
// ---------------------------------------------------------------------------

async function getJson<T>(base: string, pathAndQuery: string): Promise<T> {
  const why = tariffDown();
  if (why) throw new Error(`not reachable: ${why}`);
  const res = await patientFetch(`${base}${pathAndQuery}`, { headers: { "user-agent": UA, accept: "application/json" }, redirect: "error" }, TIMEOUT_MS).catch((e: Error) => {
    markDown(e.message);
    throw e;
  });
  const text = await res.text();
  if (text.length > MAX_RESPONSE) throw new Error("Tariff response too large");
  if (!res.ok) {
    let msg = text.slice(0, 200);
    try {
      msg = (JSON.parse(text) as { error?: string }).error ?? msg;
    } catch {
      /* keep the raw text */
    }
    throw new Error(`Tariff HTTP ${res.status}: ${msg}`);
  }
  return JSON.parse(text) as T;
}

export interface TariffPackageVuln {
  id: string;
  aliases: string[];
  summary: string;
  severity: string | null;
  affected: boolean | "unknown";
  fixed?: string;
  kev: boolean;
  epss: number | null;
  malicious: boolean;
}

export type TariffPackageResult =
  | { ok: true; vulns: TariffPackageVuln[]; malicious: string[]; knownExploited: string[]; maxEpss: number | null }
  | { ok: false; error: string; skipped?: boolean };

let coverage: Promise<string | null> | undefined;

/** null when the server has package data; otherwise why its "no vulnerabilities" means nothing. */
function packageCoverage(base: string): Promise<string | null> {
  coverage ??= getJson<{ sources: Array<{ id: string; items: number; stale: boolean }> }>(base, "/v1/sources").then(
    (r) => {
      const osv = r.sources.find((x) => x.id === "osv");
      if (!osv || osv.items === 0) return "this Tariff has no OSV package data loaded";
      if (osv.stale) return "this Tariff's OSV package data is stale";
      return null;
    },
    (e: Error) => {
      coverage = undefined;
      return e.message;
    },
  );
  return coverage;
}

/** Vulnerabilities affecting one package version, with CISA KEV and EPSS. */
export async function tariffPackage(p: PackageRef): Promise<TariffPackageResult> {
  const s = tariffSettings();
  if (!s) return { ok: false, error: "Tariff not configured", skipped: true };
  try {
    // An empty answer from a server without package data must not count as a clean bill.
    const gap = await packageCoverage(s.url);
    if (gap) return { ok: false, error: `Tariff: ${gap}` };
    const r = await getJson<{ results: { vulns: TariffPackageVuln[] } }>(s.url, `/v1/vulns?purl=${encodeURIComponent(toPurl(p))}&limit=100`);
    const vulns = r.results.vulns.filter((v) => v.affected !== false);
    const cve = (v: TariffPackageVuln) => v.aliases.find((a) => a.startsWith("CVE-")) ?? v.id;
    const epss = vulns.map((v) => v.epss).filter((x): x is number => typeof x === "number");
    return {
      ok: true,
      vulns,
      malicious: vulns.filter((v) => v.malicious).map((v) => v.id),
      knownExploited: vulns.filter((v) => v.kev).map(cve),
      maxEpss: epss.length ? Math.max(...epss) : null,
    };
  } catch (e) {
    return { ok: false, error: `Tariff: ${(e as Error).message}` };
  }
}

/** Health and freshness, for `levi doctor`. */
export async function tariffStatus(): Promise<{ ok: true; url: string; source: string; stale: string[]; sources: number } | { ok: false; url?: string; error: string }> {
  const s = tariffSettings();
  if (!s) return { ok: false, error: "not configured" };
  try {
    const r = await getJson<{ sources: Array<{ id: string; stale: boolean; items: number }> }>(s.url, "/v1/sources");
    return { ok: true, url: s.url, source: s.source, stale: r.sources.filter((x) => x.stale).map((x) => x.id), sources: r.sources.length };
  } catch (e) {
    return { ok: false, url: s.url, error: (e as Error).message };
  }
}
