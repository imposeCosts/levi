import { existsSync, lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { inClone } from "../git/clones.js";
import { open, type OpenProcess, run, type RunResult, which } from "../util/exec.js";
import { bwrapArgs, sandboxUnavailable } from "./sandbox.js";

/**
 * Runs a program that may run the project's own code: its tests, or a package manager (pnpm reads
 * .pnpmfile.cjs, yarn starts the yarn the project names, Bundler runs the Gemfile). In your own
 * repositories that happens as you would do it. In a repository that levi cloned it happens in a
 * sandbox without your home directory and tokens, or not at all.
 */
export interface ProjectRun {
  timeoutMs: number;
  /** Only used outside the sandbox. */
  keepEnv?: string[];
  env?: Record<string, string>;
  /** Use the sandbox in your own repositories too. */
  box?: boolean;
}

/** The checkout `cwd` is in: the nearest directory with a .git, file or directory. */
export function checkoutOf(cwd: string): string {
  for (let d = path.resolve(cwd); ; d = path.dirname(d)) {
    if (existsSync(path.join(d, ".git"))) return d;
    if (d === path.dirname(d)) return path.resolve(cwd);
  }
}

/** Programs only, no settings, logins or caches: pnpm's start script and uv's Pythons lead there. */
function toolDirs(): string[] {
  const share = process.env.XDG_DATA_HOME && path.isAbsolute(process.env.XDG_DATA_HOME) ? process.env.XDG_DATA_HOME : path.join(os.homedir(), ".local", "share");
  const pnpm = process.env.PNPM_HOME && path.isAbsolute(process.env.PNPM_HOME) ? process.env.PNPM_HOME : path.join(os.homedir(), ".local", "share", "pnpm");
  const home = path.basename(pnpm) === "bin" ? path.dirname(pnpm) : pnpm;
  // pnpm keeps its own program in its store. Only that: the rest of the store is your cached packages.
  const store = path.join(home, "store");
  const own = existsSync(store) ? readdirSync(store).map((v) => path.join(store, v, "links", "@", "pnpm")) : [];
  return [path.join(share, "uv", "python"), path.join(home, "bin"), path.join(home, "global"), ...own];
}

/** Throws when a sandbox is needed and there is none. */
export async function inProject(cwd: string, argv: string[], o: ProjectRun): Promise<RunResult> {
  const [bin, ...args] = argv as [string, ...string[]];
  const cloned = inClone(cwd);
  if (!cloned && !o.box) return run(bin, args, { cwd, timeoutMs: o.timeoutMs, env: o.env, keepEnv: o.keepEnv });
  const b = await box(cwd, argv, o.env);
  try {
    return await run("bwrap", b.args, { cwd: b.top, timeoutMs: o.timeoutMs, env: b.env });
  } finally {
    b.done();
  }
}

/** Starts a program of the project that keeps running, always in the sandbox. `env` is set inside it only. */
export async function openInProject(cwd: string, argv: string[], o: { timeoutMs: number; env: Record<string, string> }): Promise<OpenProcess> {
  const b = await box(cwd, argv);
  const at = b.args.lastIndexOf("--chdir");
  b.args.splice(at, 0, ...Object.entries(o.env).flatMap(([k, v]) => ["--setenv", k, v]));
  try {
    const p = open("bwrap", b.args, { cwd: b.top, timeoutMs: o.timeoutMs, env: b.env });
    return {
      ...p,
      stop: async () => {
        // A server does not look at its input.
        await p.stop(true);
        b.done();
      },
    };
  } catch (e) {
    b.done();
    throw e;
  }
}

/** Arguments for bwrap. `done` clears up after the program has ended. */
async function box(cwd: string, argv: string[], extra?: Record<string, string>): Promise<{ args: string[]; top: string; env: Record<string, string>; done: () => void }> {
  const [bin, ...args] = argv as [string, ...string[]];
  const why = await sandboxUnavailable();
  if (why) throw new Error(`${inClone(cwd) ? "code of a repository that levi cloned" : "this code"} only runs in a sandbox (${why})`);
  const program = bin.includes("/") ? path.resolve(cwd, bin) : await which(bin);
  if (!program || !existsSync(program)) throw new Error(`${bin} is not installed`);
  const top = checkoutOf(cwd);
  const cache = mkdtempSync(path.join(os.tmpdir(), "levi-run-"));
  const done = () => {
    rmSync(cache, { recursive: true, force: true });
    dropNestedGit(top);
  };
  try {
    const at = (d: string) => path.join(cache, d);
    // Package caches go to a directory of this run, on disk: the sandbox's own home is in memory.
    const env = {
      npm_config_cache: at("npm"),
      YARN_CACHE_FOLDER: at("yarn"),
      UV_CACHE_DIR: at("uv"),
      PIP_CACHE_DIR: at("pip"),
      GOPATH: at("go"),
      GOCACHE: at("gobuild"),
      CARGO_HOME: at("cargo"),
      BUNDLE_USER_HOME: at("bundle"),
      COMPOSER_HOME: at("composer"),
      // No other pnpm than the one installed here, whichever version the repository names (pnpm 11 and later; before).
      pnpm_config_pm_on_fail: "ignore",
      npm_config_manage_package_manager_versions: "false",
      ...extra,
    };
    // A neutral name: the sandbox gives programs with an agent's name that agent's login.
    const a = bwrapArgs("project", program, { cwd: top, access: "write", scratch: [cache] }, { env: {}, allowRead: toolDirs() });
    const chdir = a.lastIndexOf("--chdir");
    a[chdir + 1] = path.resolve(cwd);
    // .git says where git finds its settings, and git's settings can start programs.
    const link = path.join(top, ".git");
    if (existsSync(link)) a.splice(chdir, 0, "--ro-bind", link, link);
    return { args: [...a, ...args], top, env, done };
  } catch (e) {
    done();
    throw e;
  }
}

/** A repository planted inside the checkout has settings of its own, which git would follow later, outside the sandbox. */
export function dropNestedGit(top: string): void {
  const walk = (dir: string, first: boolean) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.name.toLowerCase() === ".git") {
        if (!first) rmSync(p, { recursive: true, force: true });
      } else if (e.isDirectory()) walk(p, false);
    }
  };
  if (lstatSync(top).isDirectory()) walk(top, true);
}
