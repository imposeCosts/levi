/** At most `max` things at the same time; the rest wait in order. */
export class Limit {
  private busy = 0;
  private waiting: Array<() => void> = [];
  readonly max: number;
  constructor(max: number) {
    this.max = max;
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    // A place is handed on directly, so nobody who comes later can take it.
    if (this.busy >= this.max) await new Promise<void>((go) => this.waiting.push(go));
    else this.busy++;
    try {
      return await fn();
    } finally {
      const next = this.waiting.shift();
      if (next) next();
      else this.busy--;
    }
  }
}

const locks = new Map<string, Limit>();
/** One at a time per key, e.g. git commands that change a repository's branches. */
export function locked<T>(key: string, fn: () => Promise<T>): Promise<T> {
  let l = locks.get(key);
  if (!l) locks.set(key, (l = new Limit(1)));
  return l.run(fn);
}

let agents = new Limit(Number.POSITIVE_INFINITY);
let stop: () => string | null = () => null;
let tests = new Limit(Number.POSITIVE_INFINITY);

/** For commands that run many agents. `why`: a reason to start no more of them, such as the budget. */
export function limitWork(o: { agents: number; tests: number; stop?: () => string | null } | null): void {
  agents = new Limit(o?.agents ?? Number.POSITIVE_INFINITY);
  tests = new Limit(o?.tests ?? Number.POSITIVE_INFINITY);
  stop = o?.stop ?? (() => null);
}

/** Every agent invocation goes through here. */
export const asAgent = <T>(fn: () => Promise<T>): Promise<T> =>
  agents.run(async () => {
    const why = stop();
    if (why) throw new Error(`not started: ${why}`);
    return fn();
  });

/** Every install and run of a project's test suite. */
export const asTest = <T>(fn: () => Promise<T>): Promise<T> => tests.run(fn);

/** `fn` for every item, at most `limit` at once; results in the order of the items. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = Array.from({ length: items.length });
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        out[idx] = await fn(items[idx]!);
      }
    }),
  );
  return out;
}
