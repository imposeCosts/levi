import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { bwrapArgs, sandboxUnavailable } from "../agents/sandbox.js";
import { run, which } from "../util/exec.js";
import { visibleFiles } from "../util/gitignore.js";
import type { ApplyResult } from "./apply.js";
import { compareLocks, lockedPackages } from "./lock-sources.js";

/**
 * uv and Poetry build a source package when that is the only way to learn its dependencies, and
 * building runs its code. uv can be told not to, so it is first tried that way. Poetry cannot, so it
 * always runs here: on a copy of the project, in a sandbox without the home directory. Only the
 * lockfile comes back, and for Poetry the new version in pyproject.toml.
 */
export const NO_BUILD = "--no-build";
/** uv's words when --no-build is what stopped it. */
export const needsBuild = (detail: string) => /building (from source|source distributions).{0,80}disabled|no usable wheels/is.test(detail);

const TOOLS = {
  uv: { lock: "uv.lock", why: "uv has to build a source package, which runs its code", env: (d: string) => ({ UV_CACHE_DIR: d }) },
  poetry: {
    lock: "poetry.lock",
    why: "Poetry may build source packages, which runs their code",
    env: (d: string) => ({
      POETRY_CACHE_DIR: path.join(d, "cache"),
      POETRY_CONFIG_DIR: path.join(d, "config"),
      POETRY_DATA_DIR: path.join(d, "data"),
      POETRY_VIRTUALENVS_PATH: path.join(d, "envs"),
      POETRY_VIRTUALENVS_IN_PROJECT: "false",
      PYTHON_KEYRING_BACKEND: "keyring.backends.null.Keyring",
    }),
  },
};

/** `wanted`: the update that was asked for; the only change accepted in pyproject.toml. */
export async function lockInSandbox(tool: keyof typeof TOOLS, cwd: string, args: string[], wanted: { name: string; version: string }, safeChain = false): Promise<ApplyResult> {
  const t = TOOLS[tool];
  const command = `${tool} ${args.join(" ")}`;
  const program = await which(tool);
  if (!program) return { applied: false, detail: `${tool} not installed` };
  const cannot = (why: string): ApplyResult => ({ applied: false, detail: `${t.why}, and ${why}. Look at the package, then run by hand: ${command}` });
  // Safe Chain does not run inside the sandbox, and leaving it out would drop a check you asked for.
  if (safeChain) return cannot("levi cannot do that through Safe Chain, which dep-policy.yaml turns on");
  const why = await sandboxUnavailable();
  if (why) return cannot(`levi only does that in a sandbox (${why})`);
  const files = visibleFiles(cwd);
  if (!files) return cannot("levi could not list the project's files to copy them");
  const box = mkdtempSync(path.join(os.tmpdir(), "levi-lock-"));
  try {
    const [copy, cache] = [path.join(box, "project"), path.join(box, "cache")];
    mkdirSync(cache);
    mkdirSync(copy);
    for (const f of files) {
      // Links are left out: they could lead out of the copy, and a build does not need them to answer.
      if (!lstatSync(path.join(cwd, f), { throwIfNoEntry: false })?.isFile()) continue;
      mkdirSync(path.dirname(path.join(copy, f)), { recursive: true });
      cpSync(path.join(cwd, f), path.join(copy, f));
    }
    const r = await run("bwrap", [...bwrapArgs(tool, program, { cwd: copy, access: "write", scratch: [cache] }, { env: {} }), ...args], { cwd: copy, timeoutMs: 10 * 60_000, env: t.env(cache) });
    if (r.exitCode !== 0) return { applied: false, detail: `${command} failed in the sandbox: ${(r.stderr || r.stdout).slice(-600)}` };
    const back = (f: string) => (lstatSync(path.join(copy, f), { throwIfNoEntry: false })?.isFile() ? readFileSync(path.join(copy, f), "utf8") : null);
    const text = back(t.lock);
    if (text === null) return cannot(`the sandbox gave no ${t.lock} back`);
    // The code that was built could write to these files. New versions are gated afterwards; this
    // catches what that gate does not see: another place for a package, or another project setting.
    const lock = path.join(cwd, t.lock);
    const was = new Map([[t.lock, existsSync(lock) ? lockedPackages(t.lock, readFileSync(lock, "utf8")) : []]]);
    const { packages, swapped } = compareLocks(was, new Map([[t.lock, lockedPackages(t.lock, text)]]));
    const odd = [...swapped, ...packages.filter((p) => p.elsewhere)];
    if (odd.length)
      return {
        applied: false,
        detail: `the new ${t.lock} takes ${odd
          .slice(0, 3)
          .map((p) => p.name)
          .join(", ")} from another place than PyPI or than before; not used`,
      };
    if (tool === "poetry") {
      const file = path.join(cwd, "pyproject.toml");
      const [before, after] = [readFileSync(file, "utf8"), back("pyproject.toml")];
      if (after === null || !onlyVersionChanged(before, after, wanted.name, wanted.version))
        return { applied: false, detail: `pyproject.toml changed in more than the version of ${wanted.name}; not used. Look at the package, then run by hand: ${command}` };
      writeFileSync(file, after);
    }
    writeFileSync(lock, text);
    return { applied: true, detail: `${command} (in a sandbox)` };
  } finally {
    rmSync(box, { recursive: true, force: true });
  }
}

/**
 * Is `after` the same pyproject.toml with only `name` added or set to exactly `version`? Takes the
 * package's own entries out of both and compares the rest line by line, ignoring blank lines, indents
 * and trailing commas. Anything it does not understand counts as a change.
 */
export function onlyVersionChanged(before: string, after: string, name: string, version: string): boolean {
  const n = name
    .split(/[-_.]+/)
    .map((s) => s.replace(/[^A-Za-z0-9]/g, "\\$&"))
    .join("[-_.]+");
  const take = (text: string) => {
    const specs: string[] = [];
    const keep = (_: string, head: string, spec: string, tail: string) => {
      specs.push(spec.replace(/[()\s]/g, "").replace(/^==?/, ""));
      return `${head}*${tail}`;
    };
    const rest = text
      // name = "1.0"   and   name = { version = "1.0", extras = [...] }
      .replace(new RegExp(`^([ \\t]*["']?${n}["']?[ \\t]*=[ \\t]*(?:\\{[^}\\n]*?\\bversion[ \\t]*=[ \\t]*)?["'])([^"'\\n]*)(["'].*)$`, "gim"), keep)
      // "name[extra] (>=1.0) ; marker"
      .replace(new RegExp(`(["']${n}(?:\\[[^\\]"'\\n]*\\])?)([ \\t]*(?:\\([^)"'\\n]*\\)|[<>=!~][^"';\\n]*)?[ \\t]*)((?:;[^\\n]*?)?["'])`, "gi"), keep);
    return { specs, rest };
  };
  const [a, b] = [take(before), take(after)];
  const left = [...a.specs];
  const changed = b.specs.filter((s) => {
    const i = left.indexOf(s);
    if (i >= 0) left.splice(i, 1);
    return i < 0;
  });
  if (b.specs.length < a.specs.length || !b.specs.includes(version) || changed.some((s) => s !== version)) return false;

  const lines = (rest: string, isNew: boolean) => {
    // A package that was not declared before is a new entry: take that out too.
    const text = isNew ? rest.replace(new RegExp(`^[ \\t]*${n}[ \\t]*=[ \\t]*"\\*"[ \\t]*$`, "gim"), "").replace(new RegExp(`,?\\s*"${n}\\*"`, "gi"), "") : rest;
    return text
      .replace(/\[[\s,]*\]/g, "[]")
      .replace(/,?[ \t]*\n?[ \t]*\]/g, "]")
      .split("\n")
      .map((l) => l.trim().replace(/,$/, ""))
      .filter(Boolean);
  };
  const added = b.specs.length - a.specs.length;
  if (added > 1) return false;
  const [x, y] = [lines(a.rest, false), lines(b.rest, added === 1)];
  // The table or list that Poetry makes for the first dependency.
  const fresh = new Set(["[tool.poetry.dependencies]", "dependencies = []"].filter((l) => added === 1 && !x.includes(l)));
  return x.join("\n") === y.filter((l) => !fresh.delete(l)).join("\n");
}
