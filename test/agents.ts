import { setTestBackend } from "../src/agents/backend.js";
import { resetAvailability } from "../src/agents/router.js";
import { BackendName } from "../src/config/schema.js";
import { fakeBackend } from "./fake-backend.js";

/** Only these backends exist; every other one reports "not here". */
export function agents(map: Partial<Record<BackendName, Parameters<typeof fakeBackend>[1]>>): Record<BackendName, ReturnType<typeof fakeBackend>> {
  resetAvailability();
  const made = {} as Record<BackendName, ReturnType<typeof fakeBackend>>;
  for (const n of BackendName.options) {
    made[n] = fakeBackend(n, map[n] ?? (() => ""), map[n] ? {} : { unavailable: "not here" });
    setTestBackend(n, made[n]);
  }
  return made;
}
