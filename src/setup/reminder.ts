import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { confirm } from "@inquirer/prompts";
import { z } from "zod";
import { Config } from "../config/schema.js";
import { loadUserConfigRaw } from "../config/user.js";
import { canAsk } from "../util/ask.js";
import { which } from "../util/exec.js";
import { log } from "../util/log.js";
import { TOOLS } from "./tools.js";

/**
 * Scanners and rules get old without a sign: an old rule set finds less and says nothing. So before a
 * check levi offers to update them, at most once per `updates.remindDays`. The dates are kept
 * outside the project, on this machine only.
 */
const State = z.object({ updated: z.number().optional(), asked: z.number().optional() });
type State = z.infer<typeof State>;

const DAY = 86_400_000;
const file = () => path.join(process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"), "levi", "updates.json");

function read(): State {
  try {
    return State.parse(JSON.parse(readFileSync(file(), "utf8")));
  } catch {
    return {};
  }
}

function save(s: State): void {
  try {
    mkdirSync(path.dirname(file()), { recursive: true, mode: 0o700 });
    writeFileSync(file(), JSON.stringify({ ...read(), ...s }), { mode: 0o600 });
  } catch {
    /* then levi asks again next time */
  }
}

export const markUpdated = (now = Date.now()) => save({ updated: now });

export const remindDays = () => Config.parse(loadUserConfigRaw()).updates.remindDays;

/** Whole days since the last `levi update`; null: never. */
export function daysSinceUpdate(now = Date.now()): number | null {
  const { updated } = read();
  return updated === undefined ? null : Math.max(0, Math.floor((now - updated) / DAY));
}

export const lastUpdateText = (days: number | null) => (days === null ? "never" : days === 0 ? "today" : `${days} day${days === 1 ? "" : "s"} ago`);

/** Asks, or without somebody to ask says it once. A failed update never stops the check that was asked for. */
export async function remindToUpdate(update: () => Promise<number>, o: { ask: boolean; now?: number }): Promise<void> {
  // A pipeline installs its tools anew for each run.
  if (process.env.CI) return;
  const now = o.now ?? Date.now();
  const every = remindDays();
  const { updated = 0, asked = 0 } = read();
  if (!every || now - Math.max(updated, asked) < every * DAY) return;
  // With nothing installed there is nothing to update; `levi doctor` and `levi go` name what is missing.
  if (!(await Promise.all(TOOLS.flatMap((t) => (t.kind === "data" ? [] : [which(t.bin)])))).some(Boolean)) return;
  save({ asked: now });
  const when = `Scanners and malware rules were last updated with levi: ${lastUpdateText(daysSinceUpdate(now))}.`;
  if (!o.ask || !canAsk()) {
    log.warn(`${when} Old rules miss new problems: run \`levi update\``);
    return;
  }
  log.info(when);
  if (!(await confirm({ message: "Update them now?", default: true }))) {
    log.info(`  later: levi update (levi asks again in ${every} days; updates.remindDays in your config changes that)`);
    return;
  }
  try {
    if (await update()) log.warn("not everything was updated; going on with what is installed");
  } catch (e) {
    log.warn(`the update failed: ${(e as Error).message}; going on with what is installed`);
  }
}
