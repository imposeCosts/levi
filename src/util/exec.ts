import type { Readable, Writable } from "node:stream";
import { execa } from "execa";
import { clip, emit } from "./events.js";

/**
 * Environment variables that never reach a child process. Scanners, package
 * managers and test suites run code from the target repo, so they must not
 * see the credentials levi itself uses.
 */
const SENSITIVE_ENV = [
  /^ANTHROPIC_/,
  /^OPENAI_/,
  /^CODEX_/,
  /^GEMINI_/,
  /^GOOGLE_API_KEY$/,
  /^SOCKET_/,
  /^GITHUB_TOKEN$/,
  /^GH_TOKEN$/,
  /^NPM_TOKEN$/,
  /^NODE_AUTH_TOKEN$/,
  /^AWS_(SECRET_ACCESS_KEY|ACCESS_KEY_ID|SESSION_TOKEN)$/,
  /^AZURE_CLIENT_SECRET$/,
  /^AWS_(PROFILE|DEFAULT_PROFILE|CONFIG_FILE|SHARED_CREDENTIALS_FILE|WEB_IDENTITY_TOKEN_FILE|ROLE_ARN)$/,
  /^SSH_AUTH_SOCK$/, // use of the ssh agent's keys; kept only for `git push`
  // Generic shapes: any *_KEY (so *_API_KEY, e.g. CURSOR_API_KEY, OPENROUTER_API_KEY), *_CREDENTIALS
  // (e.g. GOOGLE_APPLICATION_CREDENTIALS, a path to a key file), and the rest.
  /_(SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|KEY|CREDENTIALS?)$/i,
  /^npm_config_.*auth/i,
];

/** Whether levi keeps this variable from child processes. */
export const isSensitiveEnv = (name: string): boolean => SENSITIVE_ENV.some((re) => re.test(name));

export function strippedEnv(keep: string[] = [], base: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(base)) {
    if (v === undefined) continue;
    if (!keep.includes(k) && isSensitiveEnv(k)) continue;
    out[k] = v;
  }
  return out;
}

export interface RunOptions {
  cwd?: string;
  timeoutMs?: number;
  /** Max bytes kept from stdout/stderr each. */
  maxBuffer?: number;
  /** Env vars to pass through even if they look sensitive (e.g. backend login). */
  keepEnv?: string[];
  /** Extra env vars to set. */
  env?: Record<string, string>;
  input?: string;
  /** Called for each complete stdout line as it arrives (output is still buffered and returned). */
  onStdoutLine?: (line: string) => void;
  /** Leave this call out of the event log (e.g. PATH lookups). */
  quiet?: boolean;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  failed: boolean;
}

/**
 * Run a program with an argv array: never through a shell, with a stripped
 * environment, a timeout and capped output. Non-zero exits do not throw
 * (scanners exit 1 when they find something); the caller decides.
 */
export async function run(cmd: string, args: string[], opts: RunOptions = {}): Promise<RunResult> {
  const t0 = Date.now();
  if (!opts.quiet) emit("exec.start", { cmd, args: args.map((a) => clip(a, 400)), cwd: opts.cwd });
  const child = execa(cmd, args, {
    cwd: opts.cwd,
    timeout: opts.timeoutMs ?? 10 * 60_000,
    maxBuffer: opts.maxBuffer ?? 50 * 1024 * 1024,
    env: { ...strippedEnv(opts.keepEnv), ...opts.env },
    extendEnv: false,
    reject: false,
    shell: false,
    stripFinalNewline: true,
    input: opts.input,
  });
  if (opts.onStdoutLine && child.stdout) {
    let rest = "";
    const onLine = opts.onStdoutLine;
    child.stdout.on("data", (chunk: Buffer) => {
      const text = rest + chunk.toString("utf8");
      const lines = text.split("\n");
      rest = lines.pop() ?? "";
      for (const l of lines) if (l.trim()) safely(() => onLine(l));
    });
    child.stdout.on("end", () => {
      if (rest.trim()) safely(() => onLine(rest));
    });
  }
  const r = await child;
  if (!opts.quiet) {
    emit("exec.end", {
      cmd,
      args: args.map((a) => clip(a, 400)),
      exitCode: r.exitCode ?? -1,
      timedOut: r.timedOut ?? false,
      duration: Date.now() - t0,
      ...(r.exitCode !== 0 ? { stderrTail: String(r.stderr ?? "").slice(-2000) } : {}),
    });
  }
  return {
    exitCode: r.exitCode ?? -1,
    stdout: String(r.stdout ?? ""),
    stderr: String(r.stderr ?? ""),
    timedOut: r.timedOut ?? false,
    failed: r.failed ?? false,
  };
}

export interface OpenProcess {
  stdin: Writable;
  stdout: Readable;
  /** The last part of what it wrote to stderr so far. */
  stderrTail: () => string;
  /** Resolves when the process has ended, however it ended. Never rejects. */
  exited: Promise<{ exitCode: number; timedOut: boolean }>;
  /** Closes its input, which ends a well-behaved program, then stops it; `now`: without waiting for that. Resolves when it is gone. */
  stop: (now?: boolean) => Promise<void>;
}

const STDERR_TAIL = 16_000;
/** How long a program may take to leave by itself, and then to react to SIGTERM. */
const LEAVE_MS = 2_000;

/**
 * Start a program and talk to it over its standard input and output for as long as it runs.
 * The same rules as run(): an argv array, no shell, a stripped environment and a timeout.
 */
export function open(cmd: string, args: string[], opts: Pick<RunOptions, "cwd" | "timeoutMs" | "keepEnv" | "env"> = {}): OpenProcess {
  const t0 = Date.now();
  const shown = args.map((a) => clip(a, 400));
  emit("exec.start", { cmd, args: shown, cwd: opts.cwd });
  const child = execa(cmd, args, {
    cwd: opts.cwd,
    timeout: opts.timeoutMs ?? 10 * 60_000,
    forceKillAfterDelay: LEAVE_MS,
    env: { ...strippedEnv(opts.keepEnv), ...opts.env },
    extendEnv: false,
    reject: false,
    shell: false,
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    // The caller reads stdout as it comes; keeping it all as well would only cost memory.
    buffer: false,
  });
  let tail = "";
  child.stderr.on("data", (d: Buffer) => {
    tail = (tail + d.toString("utf8")).slice(-STDERR_TAIL);
  });
  // Writing to a program that has just ended fails with EPIPE; `exited` already says so.
  child.stdin.on("error", () => {});
  const exited = child.then((r) => {
    const end = { exitCode: r.exitCode ?? -1, timedOut: r.timedOut ?? false };
    emit("exec.end", { cmd, args: shown, ...end, duration: Date.now() - t0, ...(end.exitCode !== 0 ? { stderrTail: tail.slice(-2000) } : {}) });
    return end;
  });
  return {
    stdin: child.stdin,
    stdout: child.stdout,
    stderrTail: () => tail,
    exited,
    stop: async (now = false) => {
      child.stdin.end();
      const timer = setTimeout(() => child.kill(), now ? 0 : LEAVE_MS);
      // Nobody reads its output any more: a full pipe must not keep it from ending.
      child.stdout.resume();
      await exited;
      clearTimeout(timer);
    },
  };
}

function safely(fn: () => void): void {
  try {
    fn();
  } catch {
    /* a line handler must not break the run */
  }
}

const whichCache = new Map<string, string | null>();

/** Absolute path of an executable on PATH, or null. */
export async function which(cmd: string): Promise<string | null> {
  if (whichCache.has(cmd)) return whichCache.get(cmd) ?? null;
  const r = await run("sh", ["-c", 'command -v "$1"', "sh", cmd], {
    timeoutMs: 5_000,
    quiet: true,
  });
  const path = r.exitCode === 0 && r.stdout.trim() ? r.stdout.trim() : null;
  whichCache.set(cmd, path);
  return path;
}

/** First line of `<cmd> <versionArgs>`, or null when it fails. */
export async function versionOf(cmd: string, versionArgs: string[] = ["--version"]): Promise<string | null> {
  if (!(await which(cmd))) return null;
  const r = await run(cmd, versionArgs, { timeoutMs: 30_000 });
  const line = (r.stdout || r.stderr).split("\n").find((l) => l.trim());
  return line?.trim() ?? null;
}
