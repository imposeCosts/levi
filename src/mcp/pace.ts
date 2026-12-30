/** Tools that change files: after one of them, asking the same thing again makes sense. */
const CHANGES = new Set(["edit_file", "write_test_file", "rescan", "run_tests", "run_test_files"]);
/** Calls of one turn arrive together; a model needs longer than this to think of the next ones. */
const SAME_TURN_MS = 250;

/**
 * Smaller models search in circles until their turn limit cuts them off. Two notes that levi adds
 * after a tool's result help: this call was already made, and the turns are nearly used up. The
 * result itself is always given.
 */
export class Pace {
  private readonly seen = new Set<string>();
  private readonly max?: number;
  private readonly now: () => number;
  private busy = 0;
  private last = Number.NEGATIVE_INFINITY;
  private turns = 0;

  constructor(max?: number, now: () => number = Date.now) {
    this.max = max && max > 0 ? max : undefined;
    this.now = now;
  }

  /** Call when a tool starts. Returns what to tell the agent, if anything. */
  before(tool: string, input: unknown): string | undefined {
    if (this.busy === 0 && this.now() - this.last > SAME_TURN_MS) this.turns++;
    this.busy++;
    const notes: string[] = [];
    if (CHANGES.has(tool)) this.seen.clear();
    else {
      const key = JSON.stringify([tool, input ?? {}]);
      if (this.seen.has(key)) notes.push("You already made exactly this call and no file has changed since: the result is the same.");
      this.seen.add(key);
    }
    const left = this.max === undefined ? undefined : this.max - this.turns;
    if (left !== undefined && left <= Math.max(3, Math.ceil(this.max! / 4)))
      notes.push(`About ${Math.max(0, left)} of your ${this.max} turns are left. Stop searching and give your final answer in the required format.`);
    return notes.length ? `[levi] ${notes.join(" ")}` : undefined;
  }

  after(): void {
    this.busy--;
    this.last = this.now();
  }
}
