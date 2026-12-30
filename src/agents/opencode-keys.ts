import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Config } from "../config/schema.js";
import { isSensitiveEnv } from "../util/exec.js";
import { jsonc } from "../util/jsonc.js";

/**
 * opencode can read a provider's key from the environment, and levi strips such variables from
 * every program it starts. These helpers find that out before a run fails. They read the user's
 * own opencode settings, never the repository's, and return names of variables, never values.
 */

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function userConfigs(): Array<Record<string, unknown>> {
  const dir = path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "opencode");
  const files = ["config.json", "opencode.json", "opencode.jsonc"].map((f) => path.join(dir, f));
  if (process.env.OPENCODE_CONFIG) files.push(process.env.OPENCODE_CONFIG);
  return files.flatMap((f) => {
    try {
      const j = existsSync(f) ? jsonc(readFileSync(f, "utf8")) : null;
      return isObj(j) ? [j] : [];
    } catch {
      return [];
    }
  });
}

/** Names in "{env:NAME}" anywhere in a provider's settings. */
function envNames(v: unknown): string[] {
  if (typeof v === "string") return [...v.matchAll(/\{env:([A-Za-z_]\w*)\}/g)].map((m) => m[1]!);
  if (Array.isArray(v)) return v.flatMap(envNames);
  return isObj(v) ? Object.values(v).flatMap(envNames) : [];
}

const withheld = (cfg: Config, name: string) => !!process.env[name] && isSensitiveEnv(name) && !name.startsWith("OPENCODE_") && !cfg.backends.opencode.passEnv.includes(name);

/** The provider of the model used last in opencode: what it takes when no model is set. */
function lastProvider(): string | undefined {
  try {
    const file = path.join(process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"), "opencode", "model.json");
    const recent = (JSON.parse(readFileSync(file, "utf8")) as { recent?: Array<{ providerID?: unknown }> }).recent;
    const id = recent?.[0]?.providerID;
    return typeof id === "string" ? id : undefined;
  } catch {
    return undefined;
  }
}

function providerOf(cfg: Config, configs: Array<Record<string, unknown>>): string | undefined {
  const model =
    cfg.backends.opencode.model ??
    configs
      .map((c) => c.model)
      .filter((m): m is string => typeof m === "string")
      .at(-1);
  return model?.split("/")[0] || lastProvider();
}

/** Variables the chosen model's provider reads its key from, that are set here and that levi keeps from opencode. */
export function missingKeys(cfg: Config): string[] {
  const configs = userConfigs();
  const provider = providerOf(cfg, configs);
  if (!provider) return [];
  const names = configs.flatMap((c) => [c.provider, c.providers].flatMap((p) => (isObj(p) && Object.hasOwn(p, provider) ? envNames(p[provider]) : [])));
  return [...new Set(names)].filter((n) => withheld(cfg, n));
}

/** What to do about a login that fails. */
export function passEnvHint(cfg: Config, keys: string[] = missingKeys(cfg)): string {
  let names = keys;
  if (!names.length) {
    // A provider opencode knows by itself: its variable usually starts with its name.
    const prefix = providerOf(cfg, userConfigs())
      ?.toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_");
    if (prefix) names = Object.keys(process.env).filter((n) => n.startsWith(`${prefix}_`) && withheld(cfg, n));
  }
  const all = [...cfg.backends.opencode.passEnv, ...names];
  return names.length
    ? `levi does not pass ${names.join(", ")} to opencode unless you allow it: set backends.opencode.passEnv: [${all.join(", ")}] in ~/.config/levi/config.yaml.`
    : "Log in with `opencode auth login`. If opencode reads its key from an environment variable, name that variable in backends.opencode.passEnv in ~/.config/levi/config.yaml: levi does not pass keys on by itself.";
}
