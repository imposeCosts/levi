import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { detectStack, detectTestFileCommand } from "../detect/stack.js";
import { log } from "../util/log.js";
import { Config } from "./schema.js";

/**
 * Two kinds of configuration:
 *
 * - user config, ~/.config/levi/config.yaml: yours, trusted. Personal defaults (agents, models,
 *   hosts) and anything levi may execute.
 * - repo config, <repo>/.levi/config.yaml: committed with the project, so written by whoever can
 *   push to it. Trusted for everything except the "execution sinks" below: settings that make
 *   levi run a command, read or write outside the repo, pass secrets on, or send code to a host.
 *   A sink set only by the repo is used after you approve that exact value once
 *   (~/.config/levi/trust.json), or with --trust-repo-config.
 */

export function userConfigDir(): string {
  const base = process.env.XDG_CONFIG_HOME?.trim() || path.join(os.homedir(), ".config");
  return path.join(base, "levi");
}

export const userConfigFile = () => path.join(userConfigDir(), "config.yaml");
const trustFile = () => path.join(userConfigDir(), "trust.json");

/** The raw user config (an object), or {} when there is none. An invalid file is an error. */
export function loadUserConfigRaw(): Record<string, unknown> {
  const f = userConfigFile();
  if (!existsSync(f)) return {};
  const raw = YAML.parse(readFileSync(f, "utf8")) ?? {};
  if (typeof raw !== "object" || Array.isArray(raw)) throw new Error(`${f} must be a YAML mapping`);
  const parsed = Config.safeParse(raw);
  if (!parsed.success) throw new Error(`${f} is invalid:\n${parsed.error.issues.map((i) => `  ${i.path.join(".")}: ${i.message}`).join("\n")}`);
  return raw as Record<string, unknown>;
}

/** Sets (or with undefined, removes) values in the user config, keeping its other keys and comments. */
export function saveUserSettings(settings: Array<[string[], unknown]>): void {
  loadUserConfigRaw(); // refuse to rewrite an invalid file
  const f = userConfigFile();
  const doc = YAML.parseDocument(existsSync(f) ? readFileSync(f, "utf8") : "");
  for (const [key, value] of settings) {
    if (value !== undefined) doc.setIn(key, value);
    else if (doc.hasIn(key)) doc.deleteIn(key);
  }
  mkdirSync(userConfigDir(), { recursive: true });
  writeFileSync(f, doc.toString());
}

/** Objects merge key by key; arrays and scalars from `over` replace `base`. */
export function deepMerge(base: unknown, over: unknown): unknown {
  if (over === undefined) return base;
  if (!isObj(base) || !isObj(over)) return over;
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(over)) out[k] = deepMerge(base[k], v);
  return out;
}
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function getPath(o: unknown, key: string): unknown {
  return key.split(".").reduce<unknown>((x, k) => (isObj(x) ? x[k] : undefined), o);
}
function setPath(o: Record<string, unknown>, key: string, v: unknown): void {
  const parts = key.split(".");
  // Only for settings the merged config has, so what is around them exists.
  (getPath(o, parts.slice(0, -1).join(".")) as Record<string, unknown>)[parts.at(-1)!] = v;
}

// ---------------------------------------------------------------------------
// Execution sinks
// ---------------------------------------------------------------------------

const LOCAL_HOST = /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(:\d+)?\/?$/i;
export const REGISTRY_RULES = /^(builtin|auto|[prs]\/[\w.-]+)$/;
const outside = (root: string, p: string) => {
  const abs = path.resolve(root, p.replace(/^~(?=\/|$)/, os.homedir()));
  const rel = path.relative(root, abs);
  return rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
};

export interface Sink {
  key: string;
  /** What the setting makes levi do, for the approval prompt. */
  does: string;
  /** Whether this value needs approval at all. */
  risky: (v: unknown, root: string) => boolean;
}

export const SINKS: Sink[] = [
  { key: "fix.testCommand", does: "runs this command to test patches", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "fix.regressionTests.fileCommand", does: "runs this command on regression tests", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "browser.start", does: "runs this command, in a sandbox, to try vulnerabilities on the app", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "fix.worktreeDir", does: "creates git worktrees in this directory", risky: (v, root) => typeof v === "string" && outside(root, v) },
  { key: "agents.sandbox.mode", does: "decides whether agents run in a sandbox", risky: (v) => v !== "require" && v !== "auto" },
  { key: "agents.sandbox.allowRead", does: "lets sandboxed agents read these paths", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "backends.ollama.host", does: "sends your code to this Ollama host", risky: (v) => typeof v === "string" && !LOCAL_HOST.test(v) },
  { key: "backends.opencode.passEnv", does: "passes these environment variables (possibly secrets) to opencode", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "backends.grok.passEnv", does: "passes these environment variables (possibly secrets) to Grok", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "backends.antigravity.passEnv", does: "passes these environment variables (possibly secrets) to Antigravity", risky: (v) => Array.isArray(v) && v.length > 0 },
  { key: "backends.cursor.passEnv", does: "passes these environment variables (possibly secrets) to Cursor", risky: (v) => Array.isArray(v) && v.length > 0 },
  {
    key: "scanners.cryptogrep.policies",
    does: "reads cryptography policies from these paths outside the repository",
    risky: (v, root) => Array.isArray(v) && v.some((p) => typeof p === "string" && outside(root, p)),
  },
  {
    key: "scanners.rules",
    does: "loads scanner rules from these paths outside the repository",
    risky: (v, root) => Array.isArray(v) && v.some((r) => typeof r === "string" && !REGISTRY_RULES.test(r) && outside(root, r)),
  },
];

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

function realRoot(root: string): string {
  try {
    return realpathSync(root);
  } catch {
    return path.resolve(root);
  }
}

const valueHash = (root: string, key: string, v: unknown) => createHash("sha256").update(realRoot(root)).update("\0").update(key).update("\0").update(JSON.stringify(v)).digest("hex");

function readTrust(): Record<string, string[]> {
  try {
    const t = JSON.parse(readFileSync(trustFile(), "utf8")) as unknown;
    return isObj(t) ? (t as Record<string, string[]>) : {};
  } catch {
    return {};
  }
}

export function isTrusted(root: string, key: string, v: unknown): boolean {
  return (readTrust()[realRoot(root)] ?? []).includes(valueHash(root, key, v));
}

/** Remember that you approved this exact value for this repo. */
export function trustValue(root: string, key: string, v: unknown): void {
  const t = readTrust();
  const r = realRoot(root);
  const h = valueHash(root, key, v);
  t[r] = [...new Set([...(t[r] ?? []), h])];
  mkdirSync(userConfigDir(), { recursive: true });
  writeFileSync(trustFile(), `${JSON.stringify(t, null, 2)}\n`, { mode: 0o600 });
}

/** Commands levi would detect itself are not a repo's choice: no approval needed. */
const detected = new Map<string, { test?: string[]; file?: string[] }>();
function detectedCommands(root: string): { test?: string[]; file?: string[] } {
  let d = detected.get(root);
  if (!d) {
    try {
      const test = detectStack(root).testCommand;
      d = { test, file: detectTestFileCommand(root, test) };
    } catch {
      d = {};
    }
    detected.set(root, d);
  }
  return d;
}

export interface UntrustedSetting {
  key: string;
  value: unknown;
  does: string;
}

/** Sinks in the repo config that still need your approval. */
export function untrustedSettings(root: string, repoRaw: unknown, userRaw: unknown): UntrustedSetting[] {
  const out: UntrustedSetting[] = [];
  for (const s of SINKS) {
    const v = getPath(repoRaw, s.key);
    if (v === undefined || !s.risky(v, root)) continue;
    if (same(getPath(userRaw, s.key), v)) continue;
    if (s.key === "fix.testCommand" && same(detectedCommands(root).test, v)) continue;
    if (s.key === "fix.regressionTests.fileCommand" && same(detectedCommands(root).file, v)) continue;
    if (isTrusted(root, s.key, v)) continue;
    out.push({ key: s.key, value: v, does: s.does });
  }
  return out;
}

const warned = new Set<string>();

/** Top-level sections where the user config overrides the repo config. */
export const PERSONAL = ["agents", "backends"] as const;

/** Drop everything equal to the default, so a saved repo config states only the project's choices. */
export function pruneDefaults(value: unknown, defaults: unknown): unknown {
  if (isObj(value) && isObj(defaults)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const p = pruneDefaults(v, defaults[k]);
      if (p !== undefined) out[k] = p;
    }
    return Object.keys(out).length ? out : undefined;
  }
  return same(value, defaults) ? undefined : value;
}

/**
 * The effective config: defaults < user config < repo config, except that a repo-only
 * execution sink you have not approved falls back to the user's value (or the default).
 */
export function effectiveConfig(root: string, repoRaw: Record<string, unknown>): Config {
  const userRaw = loadUserConfigRaw();
  // Which agents you have and which models you pay for are yours: your user config wins there.
  const personal = Object.fromEntries(PERSONAL.filter((k) => userRaw[k] !== undefined).map((k) => [k, userRaw[k]]));
  const merged = deepMerge(deepMerge(userRaw, repoRaw), personal) as Record<string, unknown>;
  for (const u of untrustedSettings(root, repoRaw, userRaw)) {
    const fallback = getPath(userRaw, u.key);
    if (fallback === undefined) deleteKey(merged, u.key);
    else setPath(merged, u.key, fallback);
    const id = `${root}:${u.key}`;
    if (!warned.has(id)) {
      warned.add(id);
      log.warn(`ignoring ${u.key} from .levi/config.yaml until you approve it (levi ${u.does}: ${show(u.value)}); run levi in a terminal or pass --trust-repo-config`);
    }
  }
  return Config.parse(merged);
}

function deleteKey(o: Record<string, unknown>, key: string): void {
  const parts = key.split(".");
  const parent = getPath(o, parts.slice(0, -1).join("."));
  if (isObj(parent)) delete parent[parts.at(-1)!];
}

export const show = (v: unknown) => (Array.isArray(v) ? v.join(" ") : String(v));

/**
 * Ask once for each repo-only execution sink (at a terminal), or accept them all with
 * --trust-repo-config. Approvals are remembered per repository and exact value.
 */
export async function ensureTrust(root: string, repoRaw: Record<string, unknown>, o: { trustAll?: boolean; tty: boolean }): Promise<void> {
  let userRaw: Record<string, unknown>;
  try {
    userRaw = loadUserConfigRaw();
  } catch (e) {
    log.warn((e as Error).message);
    return;
  }
  const pending = untrustedSettings(root, repoRaw, userRaw);
  if (pending.length === 0) return;
  if (o.trustAll) {
    for (const p of pending) {
      trustValue(root, p.key, p.value);
      log.info(`trusted ${p.key} from .levi/config.yaml: ${show(p.value)}`);
    }
    return;
  }
  if (!o.tty) return; // effectiveConfig warns and falls back
  const { confirm } = await import("@inquirer/prompts");
  log.warn("This repository's .levi/config.yaml asks levi to do things that need your OK (it is committed, so anyone who can push to the repo wrote it):");
  for (const p of pending) {
    const ok = await confirm({ message: `${p.key}: levi ${p.does}:\n    ${show(p.value)}\n  Allow?`, default: false });
    if (ok) trustValue(root, p.key, p.value);
    else log.info(`  not allowed: levi uses ${p.key} from your user config or the default instead`);
  }
}
