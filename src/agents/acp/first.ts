import { log } from "../../util/log.js";
import type { AgentResult, AgentTask } from "../backend.js";

/** Programs that ACP did not start with, for the rest of this run: trying again costs time on every task. */
const failed = new Set<string>();
/** Tests only. */
export const resetAcp = () => failed.clear();

/**
 * Runs the task over ACP, or with the program's command line when ACP cannot start: too old a
 * program, no ACP in it, no login over ACP, a missing mode. Both have the same limits.
 *
 * Only until the prompt is sent (`acp` calls `prompted` then). After that the agent may have
 * changed files and used tokens, so a failure is the task's own, for the router to judge.
 */
export async function acpFirst(name: string, task: AgentTask, acp: (prompted: () => void) => Promise<AgentResult>, cli: () => Promise<AgentResult>): Promise<AgentResult> {
  if (task.ctx.cfg.backends.transport === "cli" || failed.has(name)) return cli();
  let sent = false;
  try {
    return await acp(() => (sent = true));
  } catch (e) {
    if (sent) throw e;
    const why = (e as Error).message;
    if (!failed.has(name)) log.warn(`${name}: using its command line, because ACP did not start: ${why.split("\n")[0]!.slice(0, 200)}`);
    log.debug(`ACP with ${name}: ${why}`);
    failed.add(name);
    // The command line cannot continue a session that was made over ACP.
    if (task.session) task.session.id = task.session.contextLeft = undefined;
    return cli();
  }
}
