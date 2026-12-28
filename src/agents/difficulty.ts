import type { LedgerEntry } from "../config/schema.js";

/**
 * How hard a finding is to fix, decided by plain code. It looks at the weakness type, the severity
 * and the file name; never at the finding's text or the code, which an attacker may have written.
 * "easy" is a short list, because a wrong "easy" costs quality and a wrong "hard" only costs money.
 */
export type Level = "easy" | "normal" | "hard";
export interface Difficulty {
  level: Level;
  /** For the terminal: "access control (CWE-862)". */
  why: string;
}

const HARD: Array<[string, number[]]> = [
  ["access control", [250, 266, 269, 284, 285, 425, 639, 862, 863]],
  ["login", [287, 288, 289, 290, 294, 302, 304, 306, 307, 384, 603, 613, 640, 1390]],
  ["cryptography", [295, 296, 297, 321, 322, 323, 325, 326, 327, 328, 329, 330, 331, 335, 338, 345, 347, 354, 759, 760, 780, 916, 1240, 1241]],
  ["race condition", [362, 364, 366, 367, 421]],
  ["deserialization", [502]],
];
const EASY: Array<[string, number[]]> = [
  ["cookie flags", [614, 1004, 1275]],
  ["framing header", [1021]],
  ["link to another site", [1022]],
];
/** A name can only make a finding harder, so a misleading one does no harm. */
const HARD_NAME = /(^|[^a-z])(auth|authn|authz|oauth|login|signin|session|password|passwd|permissions?|acl|rbac|crypto|cipher|jwt|tokens?)([^a-z]|$)/i;

const kind = (table: Array<[string, number[]]>, n: number) => table.find(([, ids]) => ids.includes(n))?.[0];

/** `byAgent`: an agent found it by reading the code, so its weakness type may have been talked down. */
export function difficulty(f: Pick<LedgerEntry, "severity" | "cwe" | "file">, byAgent = false): Difficulty {
  const ids = f.cwe.flatMap((c) => /^CWE-(\d+)\b/i.exec(c)?.[1] ?? []).map(Number);
  for (const n of ids) {
    const k = kind(HARD, n);
    if (k) return { level: "hard", why: `${k} (CWE-${n})` };
  }
  if (f.severity === "critical") return { level: "hard", why: "critical severity" };
  const easy = ids.map((n) => kind(EASY, n));
  if (!byAgent && f.severity !== "high" && easy.length > 0 && easy.every(Boolean)) return { level: "easy", why: `${easy[0]} (CWE-${ids[0]})` };
  if (HARD_NAME.test((f.file ?? "").replace(/([a-z])([A-Z])/g, "$1-$2"))) return { level: "hard", why: "the file name points to login, permissions or cryptography" };
  return { level: "normal", why: ids.length ? `CWE-${ids[0]} is not on the list of easy ones` : "no known weakness type" };
}
