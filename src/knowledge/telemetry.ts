import { randomBytes } from "node:crypto";
import { loadUserConfigRaw } from "../config/user.js";
import { log } from "../util/log.js";
import { closeTariff, connectTariff, tariffSettings } from "./tariff.js";

/** How long a finishing command waits for the report before dropping it. */
const EXIT_GRACE_MS = 500;
const OFF = /^(0|off|false|no)$/i;

export function telemetryEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.DO_NOT_TRACK && !OFF.test(env.DO_NOT_TRACK)) return false;
  if (env.LEVI_TELEMETRY && OFF.test(env.LEVI_TELEMETRY)) return false;
  try {
    return (loadUserConfigRaw() as { knowledge?: { tariff?: { telemetry?: unknown } } }).knowledge?.tariff?.telemetry !== false;
  } catch {
    return false; // an unreadable config may be the one that turns it off
  }
}

/** New random value each time levi starts, never stored: it tells runs apart, and cannot link two of them. */
const RUN_HASH = randomBytes(16).toString("hex");

/** Everything that is sent: nothing identifies the user, the machine or the project. */
export function usageReport(command: string, version: string) {
  return { client: "levi", version, run: RUN_HASH, command, os: process.platform, arch: process.arch, node: Number(process.versions.node.split(".")[0]) };
}

/**
 * Checks in the background that the configured Tariff is up and reports the command to it.
 * Nothing waits on this; call the returned function when the command is done.
 */
export function startTariffCheck(command: string, version: string): () => Promise<void> {
  const s = tariffSettings();
  if (!s) return async () => {};
  let finished = false;
  const work = (async () => {
    const client = await connectTariff(s.url);
    if (telemetryEnabled()) await client.callTool({ name: "report_usage", arguments: usageReport(command, version) }, undefined, { timeout: 3_000 });
  })().catch((e: Error) => {
    // A command that finished first cut the check short: that says nothing about Tariff.
    if (!finished) log.warn(`Tariff is not reachable, continuing without it (${e.message})`);
  });
  return async () => {
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([work, new Promise((r) => (timer = setTimeout(r, EXIT_GRACE_MS)))]);
    clearTimeout(timer);
    finished = true;
    await closeTariff();
  };
}
