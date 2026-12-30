/** One case: the score where "yes" is right, and the score where "no" is right. */
export interface Scored {
  id: string;
  yes: number;
  no: number;
}

/** The chance that a random "yes" case scores above a random "no" case. */
export function auroc(s: Scored[]): number {
  let n = 0;
  for (const a of s) for (const b of s) n += a.yes > b.no ? 1 : a.yes === b.no ? 0.5 : 0;
  return n / s.length ** 2;
}

/** Mean squared distance from the truth. */
export const brier = (s: Scored[]) => s.reduce((n, x) => n + (1 - x.yes) ** 2 + x.no ** 2, 0) / (2 * s.length);

/** 95% interval by resampling whole cases; the same numbers every time. */
export function bootstrap(s: Scored[], f: (s: Scored[]) => number, rounds = 1000): [number, number] {
  let seed = 42;
  // mulberry32
  const random = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const all = Array.from({ length: rounds }, () => f(s.map(() => s[Math.floor(random() * s.length)]!)));
  return [percentile(all, 0.025), percentile(all, 0.975)];
}

export function percentile(list: number[], q: number): number {
  const sorted = [...list].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] ?? Number.NaN;
}
