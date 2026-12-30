import { AsyncLocalStorage } from "node:async_hooks";

const color = process.stderr.isTTY && !process.env.NO_COLOR;
const c = (code: number) => (s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);

export const red = c(31);
export const green = c(32);
export const yellow = c(33);
export const blue = c(34);
export const dim = c(2);
export const bold = c(1);
export const magenta = c(35);
export const cyan = c(36);
/** 256-colour foreground, e.g. 208 = orange. */
export const fg = (n: number) => (s: string) => (color ? `\x1b[38;5;${n}m${s}\x1b[39m` : s);

// ---------------------------------------------------------------------------
// One live status line at the bottom of stderr (spinner while an agent works).
// Every other line printed through `printLine`/`log` clears it first and redraws it after.
// ---------------------------------------------------------------------------

let statusFn: (() => string) | null = null;
let shown = false;
let timer: ReturnType<typeof setInterval> | undefined;
const live = () => !!process.stderr.isTTY && !process.env.CI && process.env.TERM !== "dumb";

const ANSI = /\x1b\[[0-9;]*m/g;
/** Visible width without colour codes. */
export const visibleLength = (s: string) => Array.from(s.replace(ANSI, "")).length;

/** Cut `s` to `max` visible characters, keeping colour codes intact. */
export function fitWidth(s: string, max: number): string {
  if (visibleLength(s) <= max) return s;
  let out = "";
  let n = 0;
  for (let i = 0; i < s.length;) {
    if (s[i] === "\x1b") {
      const m = /^\x1b\[[0-9;]*m/.exec(s.slice(i));
      if (m) {
        out += m[0];
        i += m[0].length;
        continue;
      }
    }
    const ch = String.fromCodePoint(s.codePointAt(i)!);
    if (n >= max - 1) break;
    out += ch;
    n++;
    i += ch.length;
  }
  return `${out}…${color ? "\x1b[0m" : ""}`;
}

function hideStatus(): void {
  if (shown) process.stderr.write("\r\x1b[2K");
  shown = false;
}
function showStatus(): void {
  const s = statusFn?.();
  if (!s) return;
  process.stderr.write(fitWidth(s, Math.max(20, (process.stderr.columns || 80) - 1)));
  shown = true;
}

/** Show (or with null, remove) the live status line. A no-op when stderr is not a terminal. */
export function setStatusLine(fn: (() => string) | null): void {
  if (!live()) return;
  statusFn = fn;
  if (fn && !timer) {
    timer = setInterval(() => {
      hideStatus();
      showStatus();
    }, 100);
    timer.unref();
  } else if (!fn && timer) {
    clearInterval(timer);
    timer = undefined;
    hideStatus();
  }
}

const prefix = new AsyncLocalStorage<string>();
/** Lines printed inside `fn`, also after awaits, say which piece of work they belong to. */
export const withPrefix = <T>(name: string, fn: () => Promise<T>): Promise<T> => prefix.run(name, fn);

/** Print a line to stderr without tearing the status line. */
export function printLine(s: string): void {
  hideStatus();
  // On GitHub, a line that starts with "::" or holds "##[" is a command to the runner, and what is
  // printed here can quote the repository.
  if (process.env.GITHUB_ACTIONS === "true") s = s.replace(/^(\s*):(?=:)/gm, "$1:\u200b").replace(/##(?=\[)/g, "#\u200b#");
  const p = prefix.getStore();
  console.error(
    p
      ? s
          .split("\n")
          .map((l) => (l.trim() ? `${dim(`[${p}]`)} ${l}` : l))
          .join("\n")
      : s,
  );
  showStatus();
}

/** A line levi built itself for the runner of GitHub Actions. */
export function printRaw(s: string): void {
  console.error(s);
}

let verbose = false;
export function setVerbose(v: boolean): void {
  verbose = v;
}
export function isVerbose(): boolean {
  return verbose;
}

type Sink = (level: string, msg: string) => void;
let sink: Sink = () => {};
/** Mirror every log line into the event log (set by the CLI). */
export function setLogSink(s: Sink): void {
  sink = s;
}

let quiet: string[] | null = null;
/**
 * Run `fn` with technical messages kept off the screen (they stay in the event log). Errors, and
 * what a warning says about the sandbox, are shown at once; other warnings are counted after.
 */
export async function quietly<T>(fn: () => Promise<T>): Promise<T> {
  if (verbose || quiet) return fn();
  const held: string[] = (quiet = []);
  try {
    return await fn();
  } finally {
    quiet = null;
    if (held.length) printLine(dim(`  ${held.length} technical note${held.length === 1 ? "" : "s"} hidden: \`levi logs latest\` or --verbose shows them`));
  }
}
const show = (line: string) => {
  if (!quiet) printLine(line);
};

/** Progress and diagnostics go to stderr so stdout stays clean for --json. */
export const log = {
  info: (msg: string) => (sink("info", msg), show(msg)),
  step: (msg: string) => (sink("step", msg), show(`${blue("›")} ${msg}`)),
  ok: (msg: string) => (sink("ok", msg), show(`${green("✓")} ${msg}`)),
  warn: (msg: string) => (sink("warn", msg), quiet && !/sandbox/i.test(msg) ? void quiet.push(msg) : printLine(`${yellow("!")} ${msg}`)),
  error: (msg: string) => (sink("error", msg), printLine(`${red("✗")} ${msg}`)),
  debug: (msg: string) => {
    sink("debug", msg);
    if (verbose) printLine(dim(msg));
  },
};

/** Outside text on one line of the terminal: no control or invisible characters. */
export const plain = (s: string, max: number) => s.replace(/[\p{Cc}\p{Cf}]+/gu, " ").slice(0, max);
