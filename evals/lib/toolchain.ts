import { spawnSync } from "node:child_process";
import type { Case } from "./cases.ts";

export interface Toolchain {
  mode: "local" | "docker";
  /** Why the local toolchain was not used (docker mode only). */
  reason?: string;
  image?: string;
}

const onPath = (bin: string) => spawnSync("sh", ["-c", `command -v ${JSON.stringify(bin)}`], { stdio: "ignore" }).status === 0;
let dockerOk: boolean | undefined;
export const dockerAvailable = () => (dockerOk ??= spawnSync("docker", ["info"], { stdio: "ignore", timeout: 20_000 }).status === 0);

/** Local toolchain when every program is on PATH (and new enough), else the case's Docker image. */
export function resolveToolchain(c: Case, forceDocker: boolean): Toolchain | { skip: string } {
  let why = forceDocker ? "--docker" : "";
  if (!why) {
    const missing = c.toolchain.bins.filter((b) => !onPath(b));
    if (missing.length) why = `${missing.join(", ")} not on PATH`;
    else if (c.toolchain.versionCheck) {
      const [bin, ...args] = c.toolchain.versionCheck;
      const r = spawnSync(bin!, args, { encoding: "utf8" });
      const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
      if (!new RegExp(c.toolchain.versionPattern ?? ".").test(out)) why = `${bin} is too old (${out.split("\n")[0]?.trim()})`;
    }
  }
  if (!why) return { mode: "local" };
  if (!dockerAvailable()) return { skip: `${why}, and Docker is not available` };
  return { mode: "docker", reason: why, image: c.toolchain.image };
}

const sq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

function dockerArgs(c: Case, mount: string, timeoutSec: number): string[] {
  const uid = process.getuid?.() ?? 1000;
  const gid = process.getgid?.() ?? 1000;
  const env = Object.entries({ HOME: "/tmp", ...c.toolchain.env }).flatMap(([k, v]) => ["-e", `${k}=${v}`]);
  const user = c.toolchain.root ? [] : ["-u", `${uid}:${gid}`];
  return ["run", "--rm", "--network", "none", ...user, ...env, "-v", `${mount}:/w`, "-w", "/w", c.toolchain.image, "timeout", String(timeoutSec)];
}

/** For images that only work as root: run as root, then give every file in /w back to the caller. */
function asCaller(c: Case, cmd: string[]): string[] {
  if (!c.toolchain.root) return cmd;
  const owner = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`;
  return ["sh", "-c", `"$@"; rc=$?; chown -R ${owner} /w; exit $rc`, "sh", ...cmd];
}

/** argv to run `cmd` in `dir` with the resolved toolchain. */
export function wrap(c: Case, tc: Toolchain, cmd: string[], dir: string): string[] {
  if (tc.mode === "local") return cmd;
  return ["docker", ...dockerArgs(c, dir, c.timeout), ...asCaller(c, cmd)];
}

/**
 * argv for levi's fix.testCommand: it runs in a worktree whose path is not
 * known in advance, so the Docker form mounts the current directory.
 */
export function wrapForLevi(c: Case, tc: Toolchain, cmd: string[]): string[] {
  if (tc.mode === "local") return cmd;
  const args = dockerArgs(c, "__PWD__", c.timeout).map((a) => (a === "__PWD__:/w" ? `"$PWD":/w` : sq(a)));
  return ["sh", "-c", `exec docker ${args.join(" ")} ${asCaller(c, cmd).map(sq).join(" ")}`];
}

export interface CmdResult {
  ok: boolean;
  code: number | null;
  ms: number;
  output: string;
}

export function runCmd(argv: string[], cwd: string, timeoutSec: number, env: Record<string, string> = {}): CmdResult {
  const t0 = Date.now();
  const r = spawnSync(argv[0]!, argv.slice(1), {
    cwd,
    encoding: "utf8",
    timeout: (timeoutSec + 60) * 1000,
    maxBuffer: 64 << 20,
    env: { ...process.env, ...env },
  });
  const output = `${r.stdout ?? ""}${r.stderr ?? ""}${r.error ? `\n${r.error.message}` : ""}`;
  return { ok: r.status === 0, code: r.status, ms: Date.now() - t0, output };
}

/** Make sure the image is present (pulling it needs the network; the tests themselves never get it). */
export function ensureImage(image: string): void {
  if (spawnSync("docker", ["image", "inspect", image], { stdio: "ignore" }).status === 0) return;
  process.stderr.write(`  pulling ${image} …\n`);
  const r = spawnSync("docker", ["pull", "-q", image], { stdio: ["ignore", "ignore", "inherit"] });
  if (r.status !== 0) throw new Error(`docker pull ${image} failed`);
}
