import type { Backend } from "../../src/agents/backend.ts";
import type { BackendName, Config } from "../../src/config/schema.ts";

/** The named backend, or the first available one in config order. `getBackend` comes from the build under test. */
export async function selectBackend(getBackend: (name: BackendName) => Promise<Backend>, cfg: Config, override?: BackendName): Promise<Backend> {
  if (override) {
    const b = await getBackend(override);
    const why = await b.unavailable(cfg);
    if (why) throw new Error(`backend ${override} is not available: ${why}`);
    return b;
  }
  const reasons: string[] = [];
  for (const name of cfg.backends.order) {
    const b = await getBackend(name);
    const why = await b.unavailable(cfg);
    if (!why) return b;
    reasons.push(`${name}: ${why}`);
  }
  throw new Error(`no agent backend available:\n  ${reasons.join("\n  ")}`);
}
