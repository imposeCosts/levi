import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { lockKind } from "../deps/lock-sources.js";
import { manifestKind } from "../deps/manifests.js";
import { git } from "../git/clones.js";
import { headCommit, isGitRepo } from "../git/worktree.js";
import { parseSarif } from "../scanners/normalize.js";
import { run, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { writeFileNoFollow } from "../util/paths.js";
import { depsDiff } from "./deps-diff.js";

const MARK = "# levi pre-commit hook";
const quote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

async function hookFile(root: string): Promise<string> {
  if (!(await isGitRepo(root))) throw new Error(`${root} is not a git repository`);
  // Another tool (husky, lefthook) keeps the hooks, often in committed files: those are not ours to write.
  const own = await git(root, ["config", "--get", "core.hooksPath"]).catch(() => "");
  if (own) throw new Error(`git takes its hooks from ${own} here: add the line \`levi hook run\` to the pre-commit hook there`);
  return path.resolve(root, await git(root, ["rev-parse", "--git-path", "hooks/pre-commit"]));
}
const ours = (file: string) => lstatSync(file, { throwIfNoEntry: false })?.isFile() === true && readFileSync(file, "utf8").includes(MARK);

export async function hookInstall(root: string, cli = process.argv[1]!): Promise<number> {
  const file = await hookFile(root);
  if (lstatSync(file, { throwIfNoEntry: false }) && !ours(file)) throw new Error("there is a pre-commit hook already: add the line `levi hook run` to it");
  mkdirSync(path.dirname(file), { recursive: true });
  // Full paths: an editor that commits for you may not have levi or node on its PATH.
  writeFileNoFollow(file, `#!/bin/sh\n${MARK}: \`levi hook remove\` takes it away\nexec ${quote(process.execPath)} ${quote(realpathSync(cli))} hook run\n`);
  chmodSync(file, 0o755);
  log.ok("before every commit, levi now looks for secrets and checks new packages. To skip it once: git commit --no-verify");
  if (!(await which("gitleaks"))) log.warn("gitleaks is missing, and commits will stop without it: run `levi setup gitleaks`");
  return 0;
}

export async function hookRemove(root: string): Promise<number> {
  const file = await hookFile(root);
  if (!existsSync(file)) log.ok("there is no pre-commit hook");
  else if (!ours(file)) throw new Error("the pre-commit hook is not levi's: nothing was removed");
  else {
    rmSync(file);
    log.ok("removed levi's pre-commit hook");
  }
  return 0;
}

/** Secrets in what is about to be committed. null: could not check. */
async function stagedSecrets(root: string): Promise<Array<{ file?: string; line?: number; message: string }> | null> {
  if (!(await which("gitleaks"))) return null;
  const dir = mkdtempSync(path.join(os.tmpdir(), "levi-hook-"));
  try {
    const file = path.join(dir, "staged.sarif");
    const common = ["--report-format", "sarif", "--report-path", file, "--redact", "--no-banner", "--exit-code", "0"];
    let r = await run("gitleaks", ["git", ".", "--staged", ...common], { cwd: root, timeoutMs: 60_000 });
    // Before 8.19 the command is `protect`.
    if (r.exitCode !== 0 && /unknown (command|flag)/i.test(r.stderr)) r = await run("gitleaks", ["protect", "--staged", "--source", ".", ...common], { cwd: root, timeoutMs: 60_000 });
    if (r.exitCode !== 0 || !existsSync(file)) return null;
    return parseSarif(JSON.parse(readFileSync(file, "utf8")) as never, root, "gitleaks");
  } catch {
    return null;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** `levi hook run`: what the hook does. Any exit code but 0 stops the commit. */
export async function hookRun(root: string): Promise<number> {
  const skip = "To commit anyway: git commit --no-verify";
  const secrets = await stagedSecrets(root);
  if (!secrets) {
    log.error(`could not look for secrets: is gitleaks installed (\`levi setup gitleaks\`)? ${skip}`);
    return 1;
  }
  if (secrets.length) {
    for (const s of secrets) log.error(`${s.file ?? "?"}:${s.line ?? "?"}  ${s.message}`);
    log.error(`commit stopped: take the secret out and put it in an environment variable. ${skip}`);
    return 1;
  }
  const staged = (await git(root, ["diff", "--cached", "--name-only", "-z", "--no-renames"])).split("\0");
  if (!staged.some((f) => f && (lockKind(f) || manifestKind(f)))) return 0;
  if (!(await headCommit(root))) {
    log.warn("first commit: its packages are not checked. Run `levi scan` for that");
    return 0;
  }
  const code = await depsDiff(root, "HEAD", { agent: false });
  if (code) log.error(`commit stopped because of the packages above. ${skip}`);
  return code;
}
