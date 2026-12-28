import type { BackendName, Config } from "../config/schema.js";
import { agentTarget } from "../util/agent-ui.js";

/** Who reviewed a change: another model, the one that wrote it, or nobody. */
export type Reviewed = "other" | "same" | "none";
export type ReviewCount = Record<Reviewed, number>;

/** Different programs can run the same model, so a known model name counts too. */
export function reviewedBy(cfg: Config, wrote: BackendName | undefined, by: BackendName | undefined): Reviewed {
  if (!by) return "none";
  if (!wrote || wrote === by) return "same";
  const [a, b] = [agentTarget(wrote, cfg).model, agentTarget(by, cfg).model];
  return a && a === b ? "same" : "other";
}

export function countReviews(list: Array<Reviewed | undefined>): ReviewCount {
  const n: ReviewCount = { other: 0, same: 0, none: 0 };
  for (const r of list) if (r) n[r]++;
  return n;
}

const changes = (n: number) => `${n} code change${n === 1 ? "" : "s"}`;
const was = (n: number) => (n === 1 ? "was" : "were");

/** What the reviews are worth, for reports and pull requests. Empty when no code was changed. */
export function reviewNote(n: ReviewCount): string {
  return [
    n.other ? `${changes(n.other)} ${was(n.other)} reviewed blind by a second model.` : "",
    n.same ? `**${changes(n.same)} ${was(n.same)} reviewed by the same model that wrote ${n.same === 1 ? "it" : "them"}**: a separate run that did not see the finding, but not an independent second opinion. Read ${n.same === 1 ? "it" : "them"} yourself before you merge, or set up a second agent (\`levi doctor\`).` : "",
    n.none ? `**${changes(n.none)} ${was(n.none)} not reviewed by an agent.**` : "",
  ].filter(Boolean).join(" ");
}
