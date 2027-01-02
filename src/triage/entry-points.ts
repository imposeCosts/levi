import path from "node:path";
import type { ThreatModel } from "../config/schema.js";

type EntryPoint = ThreatModel["entryPoints"][number];

/** The files of an entry point. In the threat model they are as an agent or a person wrote them: "./src/a.js:12" too. */
export const filesOf = (e: EntryPoint): string[] => [...new Set(e.files.map((f) => path.posix.normalize(f.trim().replace(/:\d+(-\d+)?$/, ""))))];

/** The threats that name one of these entry points. */
export function threatsTo(tm: ThreatModel, entries: EntryPoint[]): ThreatModel["threats"] {
  const names = entries.map((e) => e.name.toLowerCase());
  return tm.threats.filter((t) => t.surface.some((s) => s.trim() && names.some((n) => n.includes(s.trim().toLowerCase()) || s.toLowerCase().includes(n))));
}
