import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { Config } from "../config/schema.js";
import { open, type OpenProcess, run, type RunOptions, type RunResult, strippedEnv, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { cleanSettings } from "./clean-settings.js";

/**
 * Runs an agent's own CLI in a bubblewrap sandbox (Linux). The file system starts empty: the agent
 * gets the operating system read-only, its own program and login, and the working directory levi
 * gives it. Everything else in the home directory (~/.ssh, ~/.aws, other projects) and the sockets
 * under /run (docker, the desktop's keyring) are not there.
 *
 * levi's MCP server stays outside. The agent reaches it through one socket, so the project itself
 * does not have to be in the sandbox: the server decides per role what may be read or changed.
 *
 * Not limited: the network, because the agent must reach its model. An agent can therefore still
 * send away what it is shown, and use its own login.
 */

/** What an agent CLI keeps in the home directory: its settings, login and sessions. */
const AGENT_HOME: Record<string, string[]> = {
  claude: [".claude", ".claude.json"],
  codex: [".codex"],
  opencode: [".config/opencode", ".local/share/opencode", ".local/state/opencode", ".cache/opencode"],
  "cursor-agent": [".cursor", ".config/cursor"],
  grok: [".grok"],
  // Only the login: the rest comes from a home directory that levi makes.
  agy: [".gemini/antigravity-cli/antigravity-oauth-token", ".gemini/antigravity-cli/antigravity-oauth-token-unified-session"],
};
/** What in there is about other projects, such as earlier conversations. Hidden from an agent that has its own tools. */
const AGENT_PAST: Record<string, string[]> = {
  claude: ["backups", "daemon", "debug", "file-history", "history.jsonl", "jobs", "paste-cache", "plans", "projects", "session-env", "sessions", "shell-snapshots", "state", "tmp"].map(
    (f) => `.claude/${f}`,
  ),
  codex: ["archived_sessions", "history.jsonl", "log", "memories", "sessions", "shell_snapshots"].map((f) => `.codex/${f}`),
  "cursor-agent": ["ai-tracking", "browser-logs", "chats", "plans", "projects", "snapshots"].map((f) => `.cursor/${f}`),
};
/** Variables that move those directories. */
const AGENT_HOME_ENV = ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "GROK_HOME"];
const XDG: Array<[string, string]> = [
  [".config/", "XDG_CONFIG_HOME"],
  [".local/share/", "XDG_DATA_HOME"],
  [".local/state/", "XDG_STATE_HOME"],
  [".cache/", "XDG_CACHE_HOME"],
];

/** Where the agent looks for one of its directories: the XDG variables move them, one by one. */
function agentDir(rel: string, home: string, env: NodeJS.ProcessEnv): string {
  for (const [prefix, name] of XDG) {
    const base = env[name];
    if (rel.startsWith(prefix) && base && path.isAbsolute(base)) return path.join(base, rel.slice(prefix.length));
  }
  return path.join(home, rel);
}

const SYSTEM = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt", "/nix"];
const inSystem = (p: string) => SYSTEM.some((d) => p === d || p.startsWith(`${d}/`));

export interface SandboxMounts {
  /** The agent's working directory. */
  cwd: string;
  /** What it may do there. "hidden": the directory exists but is empty. */
  access: "write" | "read" | "hidden";
  /** Directories levi made for this run (configuration in, answer out). */
  scratch?: string[];
  /** Shown in place of the working directory. */
  from?: string;
  /** Files and directories that are there but empty. */
  hide?: string[];
  /** Directories shown in place of others: [real, shown as]. */
  swap?: Array<[string, string]>;
}

export interface McpCommand {
  command: string;
  args: string[];
}

/** An agent that is started through another program, such as an ACP adapter. */
export interface AgentProgram {
  /** Whose login and settings it may use: a key of AGENT_HOME. */
  login: string;
  /** The program to start: a name on PATH or an absolute path. */
  file: string;
  /** Arguments that always come first, e.g. the adapter's script. */
  args?: string[];
  /** Other programs and scripts it needs, as absolute paths. */
  needs?: string[];
}

export interface AgentBox {
  /** How the agent starts levi's MCP server. */
  mcp: McpCommand;
  sandboxed: boolean;
  run(args: string[], opts: RunOptions, mounts: SandboxMounts): Promise<RunResult>;
  /** Like run(), for an agent levi talks to while it runs. */
  open(args: string[], opts: RunOptions, mounts: SandboxMounts): OpenProcess;
  close(): void;
}

let probe: Promise<string | null> | null = null;
/** null when bubblewrap works here, otherwise why not. */
export function sandboxUnavailable(): Promise<string | null> {
  probe ??= (async () => {
    if (process.platform !== "linux") return `only available on Linux (this is ${process.platform})`;
    if (!(await which("bwrap"))) return "bubblewrap (bwrap) is not installed";
    const r = await run("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"], { timeoutMs: 10_000, quiet: true });
    return r.exitCode === 0 ? null : `bubblewrap does not work here: ${r.stderr.trim().split("\n")[0]?.slice(0, 200) || `exit ${r.exitCode}`}`;
  })();
  return probe;
}
/** Tests only. */
export const resetSandboxProbe = () => {
  probe = null;
  warned = false;
};

let warned = false;

/** A Python program in a virtual environment (pipx, uv tool) needs that environment and the Python it was made from. */
function venvMounts(real: string): string[] | null {
  const env = path.dirname(path.dirname(real));
  let cfg: string;
  try {
    cfg = readFileSync(path.join(env, "pyvenv.cfg"), "utf8");
  } catch {
    return null;
  }
  const home = os.homedir();
  // Not a shared directory: ~/.local holds far more than Python.
  const narrow = (d: string) => path.isAbsolute(d) && !`${home}${path.sep}`.startsWith(d.endsWith(path.sep) ? d : `${d}${path.sep}`) && d !== path.join(home, ".local");
  if (!narrow(env)) return null;
  const out = ["--ro-bind", env, env];
  // The link in the environment and the "home" line may name the same Python in two ways.
  const from = [/^home\s*=\s*(.+)$/m.exec(cfg)?.[1]?.trim()];
  try {
    const py = path.join(env, "bin", "python");
    if (lstatSync(py).isSymbolicLink()) from.push(path.dirname(path.resolve(path.dirname(py), readlinkSync(py))));
    from.push(path.dirname(realpathSync(py)));
  } catch {
    /* no such link */
  }
  for (const prefix of new Set(from.filter((d): d is string => !!d).map((d) => path.dirname(d))))
    if (prefix !== env && !inSystem(`${prefix}${path.sep}x`) && narrow(prefix) && existsSync(prefix)) out.push("--ro-bind", prefix, prefix);
  return out;
}

/** Where a program lives, as mounts: enough for it to start, not the directory tree around it. */
function programMounts(file: string): string[] {
  const real = realpathSync(file);
  const out: string[] = [];
  if (!inSystem(real)) {
    const venv = venvMounts(real);
    if (venv) return [...venv, ...(file !== real && !inSystem(file) ? ["--symlink", real, file] : [])];
    const mod = real.indexOf(`${path.sep}node_modules${path.sep}`);
    const dir = path.dirname(real);
    // An npm package needs its neighbours; a versioned install directory holds its own files; in a
    // shared bin directory only the program itself is meant.
    const src = mod >= 0 ? real.slice(0, mod + "/node_modules".length) : path.basename(dir) === "bin" || dir === os.homedir() ? real : dir;
    out.push("--ro-bind", src, src);
  }
  if (file !== real && !inSystem(file)) {
    // A script finds its neighbours through the link, so keep it a link; then its target must be there too.
    out.push("--symlink", real, file);
  }
  return out;
}

export function bwrapArgs(bin: string, program: string, m: SandboxMounts, o: { socketDir?: string; allowRead?: string[]; env?: NodeJS.ProcessEnv; needs?: string[] } = {}): string[] {
  const home = os.homedir();
  const env = o.env ?? process.env;
  const a = ["--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try"];
  for (const d of SYSTEM) {
    const st = lstatSync(d, { throwIfNoEntry: false });
    if (st?.isSymbolicLink()) a.push("--symlink", readlinkSync(d), d);
    else if (st) a.push("--ro-bind", d, d);
  }
  a.push("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run", "--dir", home);
  const resolv = existsSync("/etc/resolv.conf") ? realpathSync("/etc/resolv.conf") : "";
  if (resolv && !inSystem(resolv)) a.push("--ro-bind", resolv, resolv);

  for (const p of new Set([program, process.execPath, ...(o.needs ?? [])])) a.push(...programMounts(p));
  const own = [...(AGENT_HOME[bin] ?? []).map((p) => agentDir(p, home, env)), ...AGENT_HOME_ENV.map((k) => env[k]).filter((p): p is string => !!p && path.isAbsolute(p))];
  for (const p of own) a.push("--bind-try", p, p);
  if (env.NODE_EXTRA_CA_CERTS) a.push("--ro-bind-try", env.NODE_EXTRA_CA_CERTS, env.NODE_EXTRA_CA_CERTS);
  for (const p of o.allowRead ?? []) {
    const abs = path.resolve(p.replace(/^~(?=\/|$)/, home));
    a.push("--ro-bind-try", abs, abs);
  }
  // These come last, so that nothing above covers them, and outer directories before inner ones:
  // a scratch directory that holds a read-only working directory must not make it writable.
  const cwd = m.access === "hidden" ? ["--tmpfs", m.cwd] : [m.access === "write" ? "--bind" : "--ro-bind", m.from ?? m.cwd, m.cwd];
  const last = [
    { dir: m.cwd, args: cwd },
    ...(m.scratch ?? []).map((d) => ({ dir: d, args: ["--bind", d, d] })),
    ...(m.hide ?? []).flatMap((p) => {
      const st = lstatSync(p, { throwIfNoEntry: false });
      return !st || st.isSymbolicLink() ? [] : [{ dir: p, args: st.isDirectory() ? ["--tmpfs", p] : ["--ro-bind", "/dev/null", p] }];
    }),
    ...(m.swap ?? []).map(([real, as]) => ({ dir: as, args: ["--bind", real, as] })),
  ];
  for (const x of last.sort((p, q) => p.dir.length - q.dir.length)) a.push(...x.args);
  if (o.socketDir) a.push("--ro-bind", o.socketDir, o.socketDir);
  a.push("--chdir", m.cwd, "--", program);
  return a;
}

/** The directories and files of AGENT_PAST that exist, each with an empty one in `blank` that lasts as long as the box. */
function blankPast(login: string, blank: string): Array<[string, string]> {
  const home = os.homedir();
  const moved = { claude: process.env.CLAUDE_CONFIG_DIR, codex: process.env.CODEX_HOME }[login];
  return (AGENT_PAST[login] ?? []).flatMap((rel, i): Array<[string, string]> => {
    const real = moved && path.isAbsolute(moved) ? path.join(moved, rel.split("/").slice(1).join("/")) : path.join(home, rel);
    const st = lstatSync(real, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink()) return [];
    const empty = path.join(blank, String(i));
    if (st.isDirectory()) mkdirSync(empty);
    else writeFileSync(empty, "");
    return [[empty, real]];
  });
}

/** Runs in the sandbox instead of the MCP server: passes standard input and output on to the socket, and ends when the server does. */
const BRIDGE =
  'const s=require("net").connect({path:process.argv[1],allowHalfOpen:true});process.stdin.pipe(s);s.pipe(process.stdout);s.on("end",()=>s.destroy());s.on("close",()=>process.exit(0));s.on("error",()=>process.exit(1))';

/** Starts the real MCP server, outside the sandbox, for each connection to a socket. */
async function serve(mcp: McpCommand): Promise<{ dir: string; socket: string; close: () => void }> {
  // Under the system's temporary directory: a socket path may have only about 100 characters.
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-mcp-"));
  const socket = path.join(dir, "s");
  // Node 22 cuts a longer path short without a word, and would listen somewhere else.
  if (Buffer.byteLength(socket) > 103) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error("the path of the temporary directory (TMPDIR) is too long for the sandbox's socket");
  }
  const children = new Set<ChildProcess>();
  const server = net.createServer({ allowHalfOpen: true }, (conn) => {
    const child = spawn(mcp.command, mcp.args, { stdio: ["pipe", "pipe", "ignore"], env: strippedEnv(), shell: false });
    children.add(child);
    conn.pipe(child.stdin);
    child.stdout.pipe(conn);
    // Either side may go first; the other must not bring levi down.
    for (const s of [conn, child.stdin, child.stdout]) s.on("error", () => {});
    // A client may close its side and still wait for the answer; stop when either side is gone.
    child.on("error", () => conn.destroy());
    child.on("close", () => {
      children.delete(child);
      // Both directions, after the last answer: what the client still sends has no reader.
      conn.destroySoon();
    });
    conn.on("close", () => child.kill());
  });
  const close = () => {
    server.close();
    for (const c of children) c.kill();
    rmSync(dir, { recursive: true, force: true });
  };
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socket, resolve);
    });
  } catch (e) {
    close();
    throw e;
  }
  return { dir, socket, close };
}

/** Why agents run without a sandbox here, or null when they have one. */
export const noSandbox = async (cfg: Config): Promise<string | null> => (cfg.agents.sandbox.mode === "off" ? 'agents.sandbox.mode is "off"' : sandboxUnavailable());

/**
 * Prepare to run `bin` for one agent task, sandboxed as the configuration asks. Always close() it.
 * An agent with its own tools (`locked` false) never runs outside the sandbox.
 */
export async function openAgentBox(cfg: Config, agent: string | AgentProgram, mcp: McpCommand, locked = true): Promise<AgentBox> {
  const { mode, allowRead } = cfg.agents.sandbox;
  const { login, file: bin, args: first = [], needs }: AgentProgram = typeof agent === "string" ? { login: agent, file: agent } : agent;
  const plain: AgentBox = {
    mcp,
    sandboxed: false,
    run: (args, opts) => run(bin, [...first, ...args], opts),
    open: (args, opts) => open(bin, [...first, ...args], opts),
    close: () => {},
  };
  if (mode === "off" && locked) return plain;
  const why = await noSandbox(cfg);
  const program = why ? null : path.isAbsolute(bin) ? bin : await which(bin);
  if (why || !program) {
    if (!locked) throw new Error(`${login} is not available: with its own tools it only runs in a sandbox, but ${why ?? `${bin} was not found`}`);
    if (mode === "require") throw new Error(`agents.sandbox.mode is "require", but ${why ?? `${bin} was not found`}`);
    if (!warned) log.warn(`agents run without a sandbox: ${why ?? `${bin} was not found`}. They could read files outside the project (see "Agent sandbox" in the README)`);
    warned = true;
    return plain;
  }
  const server = await serve(mcp);
  const blank = locked ? undefined : mkdtempSync(path.join(os.tmpdir(), "levi-blank-"));
  let past: Array<[string, string]> = [];
  try {
    if (blank) past = [...blankPast(login, blank), ...cleanSettings(login, path.join(blank, "settings"))];
  } catch (e) {
    server.close();
    rmSync(blank!, { recursive: true, force: true });
    throw e;
  }
  const boxed = (args: string[], m: SandboxMounts) => [...bwrapArgs(login, program, { ...m, swap: [...past, ...(m.swap ?? [])] }, { socketDir: server.dir, allowRead, needs }), ...first, ...args];
  return {
    mcp: { command: process.execPath, args: ["-e", BRIDGE, server.socket] },
    sandboxed: true,
    run: (args, opts, mounts) => run("bwrap", boxed(args, mounts), opts),
    open: (args, opts, mounts) => open("bwrap", boxed(args, mounts), opts),
    close: () => {
      server.close();
      if (blank) rmSync(blank, { recursive: true, force: true });
    },
  };
}
