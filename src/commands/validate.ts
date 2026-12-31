import type { BackendName } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { openFindings } from "../triage/ledger.js";
import { inBrowser, validateFindings } from "../triage/browser.js";
import { log } from "../util/log.js";

/** `levi validate [ids...]`: exits 2 when a vulnerability was shown to work, 1 when nothing could be tried. */
export async function validate(root: string, ids: string[], opts: { backend?: BackendName; max?: number }): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` and `levi scan` first");
  const open = openFindings(state.ledger());
  const named = ids.length ? open.filter((f) => ids.some((id) => f.fingerprint.startsWith(id))) : open;
  const targets = named
    .filter(inBrowser)
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
    .slice(0, opts.max ?? (ids.length ? undefined : state.config().browser.maxFindings));
  if (!targets.length) {
    log.ok(named.length ? "none of these findings is of a kind that shows in a browser" : "no open findings to try");
    return 0;
  }
  const shown = await validateFindings(root, state, targets, opts);
  if (shown === null) return 1;
  log.ok(`${shown} of ${targets.length} shown to work in a browser. The others are not proven safe.`);
  return shown ? 2 : 0;
}
