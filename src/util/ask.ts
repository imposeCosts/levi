let auto = false;

/** `--auto`: never ask, even at a terminal. */
export function setAuto(on: boolean): void {
  auto = on;
}

/** Whether a person can answer questions now. Every question goes through this, except in `levi chat`. */
export const canAsk = (): boolean => !auto && !!process.stdin.isTTY;
