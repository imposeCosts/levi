import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, vi } from "vitest";
import type { Config, LedgerEntry } from "../src/config/schema.js";
import { ProjectFacts } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import { trustValue } from "../src/config/user.js";
import type * as Exec from "../src/util/exec.js";

/**
 * Shared pieces for tests that drive whole commands without the network, real scanners, a
 * terminal or this machine's own configuration.
 */

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

type Reply = string | Partial<Exec.RunResult>;
/** Scripted programs by name. git, tar, sh and node are real; anything else is "not installed". */
export const programs = new Map<string, (args: string[], opts: Exec.RunOptions) => Reply | Promise<Reply>>();
/** Where a scripted program is, when that is not /usr/bin. */
export const places = new Map<string, string>();
export const ran: Array<{ cmd: string; args: string[]; opts: Exec.RunOptions }> = [];
const REAL = new Set(["git", "tar", "sh", "node"]);

/** Use as: vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig())) */
export function fakeExec(real: typeof Exec): typeof Exec {
  const which: typeof Exec.which = async (cmd) => places.get(cmd) ?? (programs.has(cmd) ? `/usr/bin/${cmd}` : REAL.has(cmd) ? real.which(cmd) : null);
  const run: typeof Exec.run = async (cmd, args, opts = {}) => {
    ran.push({ cmd, args, opts });
    const program = programs.get(cmd);
    if (!program) {
      if (REAL.has(cmd) || path.isAbsolute(cmd)) return real.run(cmd, args, opts);
      return { exitCode: -1, stdout: "", stderr: `spawn ${cmd} ENOENT`, timedOut: false, failed: true };
    }
    const reply = await program(args, opts);
    const r = { exitCode: 0, stdout: "", stderr: "", timedOut: false, failed: false, ...(typeof reply === "string" ? { stdout: reply } : reply) };
    if (opts.onStdoutLine) for (const line of r.stdout.split("\n")) if (line.trim()) opts.onStdoutLine(line);
    return r;
  };
  const versionOf: typeof Exec.versionOf = async (cmd, args = ["--version"]) => ((await which(cmd)) ? ((await run(cmd, args)).stdout.split("\n")[0]?.trim() ?? null) : null);
  // Scripted programs answer once and speak no ACP, so levi uses their command line.
  const open: typeof Exec.open = (cmd, args, opts) => {
    if (programs.has(cmd) || !(REAL.has(cmd) || path.isAbsolute(cmd))) throw new Error(`${cmd}: no ACP in this test`);
    return real.open(cmd, args, opts);
  };
  return { ...real, which, run, open, versionOf };
}

/** `gh` with these pull requests on GitHub; `pr create` answers with `url`. */
export function ghWith(url: string, pulls: Array<Record<string, unknown>> = []): (args: string[]) => string {
  return (args) => {
    if (args[0] !== "pr" || args[1] !== "list") return `${url}\n`;
    const head = args.includes("--head") ? args[args.indexOf("--head") + 1] : null;
    const all = pulls.map(
      (p, i) => ({ number: i + 1, url: `https://github.com/o/r/pull/${i + 1}`, state: "OPEN", headRefOid: "0".repeat(40), baseRefName: "main", body: "", ...p }) as Record<string, unknown>,
    );
    return JSON.stringify(all.filter((p) => (head ? p.headRefName === head : p.state === "OPEN")));
  };
}

// ---------------------------------------------------------------------------
// Questions at the terminal
// ---------------------------------------------------------------------------

/** Answers in the order the questions come. A function gets the question's options. */
export const answers: unknown[] = [];
export const asked: string[] = [];

export function fakePrompts() {
  const ask = async (o: { message: string }) => {
    asked.push(o.message);
    if (answers.length === 0) throw new Error(`unexpected question: ${o.message}`);
    const a = answers.shift();
    if (a instanceof Error) throw a;
    return typeof a === "function" ? a(o) : a;
  };
  return { select: ask, input: ask, confirm: ask, checkbox: ask };
}

/** What Inquirer throws on Ctrl-C. */
export const ctrlC = () => Object.assign(new Error("User force closed the prompt"), { name: "ExitPromptError" });

export function setTty(on: boolean, stream: NodeJS.ReadStream | NodeJS.WriteStream = process.stdin): void {
  Object.defineProperty(stream, "isTTY", { value: on, configurable: true, writable: true });
}

// ---------------------------------------------------------------------------
// Files, home directory, repositories
// ---------------------------------------------------------------------------

const made: string[] = [];
export function tmp(prefix = "levi-t-"): string {
  const d = mkdtempSync(path.join(os.tmpdir(), prefix));
  made.push(d);
  return d;
}

/** An empty home, so no test reads or writes this machine's levi settings or logins. Call at the top of a file. */
export function isolate(): string {
  const home = tmp("levi-home-");
  process.env.HOME = home;
  process.env.XDG_CONFIG_HOME = path.join(home, ".config");
  process.env.XDG_DATA_HOME = path.join(home, ".local", "share");
  process.env.XDG_STATE_HOME = path.join(home, ".local", "state");
  process.env.LEVI_TARIFF_URL = "off";
  // The default rules include p/default, which a scan downloads.
  const real = globalThis.fetch;
  globalThis.fetch = (input, init) => ((input instanceof Request ? input.url : String(input)).startsWith("https://semgrep.dev/") ? Promise.reject(new Error("offline in tests")) : real(input, init));
  for (const k of Object.keys(process.env)) if (/^(SOCKET_|ANTHROPIC_|OPENAI_|CURSOR_|OPENCODE_|GH_|GITHUB_|LEVI_DEBUG|CI$)/.test(k)) delete process.env[k];
  setTty(false);
  afterAll(() => made.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
  return home;
}

export function write(root: string, files: Record<string, string>): void {
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), text);
  }
}

export const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

export function commit(root: string, message = "change"): string {
  git(root, "add", "-A");
  git(root, "-c", "user.name=Dev", "-c", "user.email=dev@example.com", "commit", "-qm", message);
  return git(root, "rev-parse", "HEAD");
}

/** A git repository with one commit. */
export function repo(files: Record<string, string> = { "README.md": "demo\n" }): string {
  const root = tmp("levi-repo-");
  git(root, "init", "-q", "-b", "main");
  write(root, files);
  commit(root, "init");
  return root;
}

type Deep<T> = { [K in keyof T]?: T[K] extends unknown[] ? T[K] : T[K] extends object ? Deep<T[K]> : T[K] };

/** Set up .levi/ as `levi init` leaves it; commands in the config are approved. */
export function levi(root: string, config: Deep<Config> = {}, project: Partial<ProjectFacts> = {}): ProjectState {
  const state = new ProjectState(root);
  state.ensure();
  writeFileSync(state.p("config.yaml"), JSON.stringify({ version: 1, ...config }));
  state.saveProject(ProjectFacts.parse({ name: "demo", detectedAt: "2026-01-01", ...project }));
  if (config.fix?.testCommand) trustValue(root, "fix.testCommand", config.fix.testCommand);
  if (config.fix?.regressionTests?.fileCommand) trustValue(root, "fix.regressionTests.fileCommand", config.fix.regressionTests.fileCommand);
  return state;
}

export function finding(o: Partial<LedgerEntry> = {}): LedgerEntry {
  return {
    fingerprint: "semgrep:abc123",
    tool: "opengrep",
    ruleId: "js.sqli",
    category: "injection",
    title: "SQL injection",
    message: "user input reaches a query",
    severity: "high",
    scannerSeverity: "high",
    file: "src/db.js",
    line: 1,
    fixedVersions: [],
    cwe: ["CWE-89"],
    owaspTop10: ["A05"],
    asvs: ["V1"],
    absorbed: [],
    status: "open",
    firstSeen: "2026-01-01T00:00:00.000Z",
    lastSeen: "2026-01-01T00:00:00.000Z",
    ...o,
  };
}

export function saveFindings(state: ProjectState, findings: LedgerEntry[]): void {
  state.saveLedger({ version: 1, updatedAt: "2026-01-01T00:00:00.000Z", findings });
}

/** A SARIF report with these results. */
export function sarif(results: Array<{ ruleId: string; file?: string; line?: number; level?: string; text?: string; snippet?: string; severity?: string }>, run: object = {}): string {
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "t", rules: results.map((r) => ({ id: r.ruleId, properties: r.severity ? { "security-severity": r.severity } : {} })) } },
        results: results.map((r) => ({
          ruleId: r.ruleId,
          level: r.level ?? "error",
          message: { text: r.text ?? r.ruleId },
          locations: [{ physicalLocation: { artifactLocation: { uri: r.file ?? "src/db.js" }, region: { startLine: r.line ?? 1, snippet: { text: r.snippet ?? `line of ${r.ruleId}` } } } }],
        })),
        ...run,
      },
    ],
  });
}

export const osvJson = (pkgs: Array<{ name: string; version: string; ecosystem?: string; id?: string; fixed?: string; lock?: string; severity?: string; summary?: string }>, root = ".") =>
  JSON.stringify({
    results: pkgs.map((p) => ({
      source: { path: path.join(root, p.lock ?? "package-lock.json"), type: "lockfile" },
      packages: [
        {
          package: { name: p.name, version: p.version, ecosystem: p.ecosystem ?? "npm" },
          vulnerabilities: [
            {
              id: p.id ?? "GHSA-aaaa-bbbb-cccc",
              summary: p.summary ?? "bad",
              database_specific: { severity: p.severity ?? "HIGH" },
              affected: [{ package: { name: p.name, ecosystem: p.ecosystem ?? "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, ...(p.fixed ? [{ fixed: p.fixed }] : [])] }] }],
            },
          ],
          groups: [{ ids: [p.id ?? "GHSA-aaaa-bbbb-cccc"], max_severity: p.severity === "LOW" ? "2.0" : "8.1" }],
        },
      ],
    })),
  });

// ---------------------------------------------------------------------------
// Network and output
// ---------------------------------------------------------------------------

type Route = [RegExp, object | string | number | null | ((url: string, init?: RequestInit) => unknown)];
/** Replaces fetch. A number is a status, a Response is used as is, anything else is a JSON body; no route = offline. */
export function stubFetch(routes: Route[]): string[] {
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (input: string | URL | Request, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    urls.push(url);
    for (const [re, reply] of routes) {
      if (!re.test(url)) continue;
      const v = typeof reply === "function" ? await reply(url, init) : reply;
      if (v instanceof Response) return typeof reply === "function" ? v : v.clone();
      if (v instanceof Error) throw v;
      return typeof v === "number"
        ? new Response(`status ${v}`, { status: v })
        : new Response(typeof v === "string" ? v : JSON.stringify(v), { status: 200, headers: { "content-type": "application/json" } });
    }
    throw new Error(`offline: ${url}`);
  });
  return urls;
}

/** What a command prints: stdout (console.log) and stderr (the log). */
export function capture(): { out: () => string; err: () => string } {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a) => void out.push(a.join(" ")));
  vi.spyOn(console, "error").mockImplementation((...a) => void err.push(a.join(" ")));
  return { out: () => out.join("\n"), err: () => err.join("\n") };
}
