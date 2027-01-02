/** CVSS 3.1: vectors and the arithmetic (https://www.first.org/cvss/v3.1/specification-document). */

export type Metrics = Record<string, string>;

const BASE: Record<string, string> = { AV: "NALP", AC: "LH", PR: "NLH", UI: "NR", S: "UC", C: "HLN", I: "HLN", A: "HLN" };
const BASE_KEYS = Object.keys(BASE);

/** The base metrics in a vector, with or without "CVSS:3.1/" before it. Null unless each is there once and valid. */
export function parseVector(text: string): Metrics | null {
  const m: Metrics = {};
  for (const part of text.trim().toUpperCase().split("/")) {
    const [key, value, ...more] = part.split(":");
    if (!key || !value || more.length) return null;
    if (key === "CVSS") {
      if (value !== "3.0" && value !== "3.1") return null;
      continue;
    }
    if (!Object.hasOwn(BASE, key)) continue;
    if (value.length !== 1 || !BASE[key]!.includes(value) || m[key]) return null;
    m[key] = value;
  }
  return BASE_KEYS.every((k) => m[k]) ? m : null;
}

export const toVector = (m: Metrics) => `CVSS:3.1/${[...BASE_KEYS, "CR", "IR", "AR", "MAV"].flatMap((k) => (m[k] ? [`${k}:${m[k]}`] : [])).join("/")}`;

/** A vector without what it says about this project, for text that can be public. */
export const baseVector = (vector: string): string => {
  const m = parseVector(vector);
  return m ? toVector(Object.fromEntries(BASE_KEYS.map((k) => [k, m[k]!]))) : vector;
};

const WEIGHT: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
  REQ: { H: 1.5, M: 1, L: 0.5 },
};
const PR_WEIGHT: Record<string, Record<string, number>> = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };

/** Up to one decimal, without the errors of floating point (appendix A of the specification). */
function roundUp(x: number): number {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
}

/** The environmental score of these metrics. Without CR, IR, AR and MAV that is the base score. */
function calculate(m: Metrics, environment: boolean): number {
  const changed = m.S === "C";
  const part = (metric: string, req: string) => 1 - WEIGHT.CIA![m[metric]!]! * (environment ? WEIGHT.REQ![m[req] ?? "M"]! : 1);
  const miss = Math.min(1 - part("C", "CR") * part("I", "IR") * part("A", "AR"), environment ? 0.915 : 1);
  const impact = !changed ? 6.42 * miss : environment ? 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13 : 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * WEIGHT.AV![(environment && m.MAV) || m.AV!]! * WEIGHT.AC![m.AC!]! * PR_WEIGHT[m.S!]![m.PR!]! * WEIGHT.UI![m.UI!]!;
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));
}

export const baseScore = (m: Metrics): number => calculate(m, false);

/** With nothing known about the environment this is the base score, which the formula for environments misses by 0.1 at times. */
export const environmentalScore = (m: Metrics): number => (m.CR || m.IR || m.AR || m.MAV ? calculate(m, true) : baseScore(m));
