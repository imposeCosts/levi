import type { AgentTask, Backend } from "../src/agents/backend.js";
import type { BackendName } from "../src/config/schema.js";

/** A scripted backend: `reply` decides the answer (or throws) for each task. */
export function fakeBackend(name: BackendName, reply: (t: AgentTask) => string | Promise<string>, opts: { unavailable?: string } = {}): Backend & { calls: AgentTask[] } {
  const calls: AgentTask[] = [];
  return {
    name,
    calls,
    unavailable: async () => opts.unavailable ?? null,
    async run(t) {
      calls.push(t);
      return { text: await reply(t), backend: name };
    },
  };
}
