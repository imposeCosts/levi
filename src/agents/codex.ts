import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { which } from "../util/exec.js";
import { hasIgnoreRules, materializeVisible } from "../util/gitignore.js";
import { log } from "../util/log.js";
import type { Backend } from "./backend.js";
import { mcpServerCommand } from "./mcp-config.js";
import { openAgentBox } from "./sandbox.js";

const toml = (s: string) => JSON.stringify(s); // TOML basic strings use JSON-compatible escaping

/**
 * Shells out to the user's own `codex` CLI (`codex exec`), sandboxed
 * read-only for every role except `fix` (workspace-write; `test` writes only
 * through the levi MCP tool write_test_file), with the levi
 * MCP server passed in through -c config overrides.
 *
 * Codex's own shell tools cannot be limited to non-ignored files, so every
 * role except `fix` runs in a copy of the repo that holds only the files git
 * does not ignore (tracked + untracked-not-ignored, no symlinks). `fix` must
 * edit the real tree: it runs in levi's worktree, which is checked out
 * from HEAD and so has no ignored files to begin with. The levi MCP tools
 * still work on the real tree, with the same .gitignore checks as elsewhere.
 * Codex's read-only sandbox does not stop it reading paths outside its
 * directory; levi's own sandbox (sandbox.ts) does, where it is available.
 */
export const codexBackend: Backend = {
  name: "codex",

  async unavailable() {
    return (await which("codex")) ? null : "`codex` not on PATH";
  },

  async run(task) {
    const { cfg } = task.ctx;
    const tmp = mkdtempSync(path.join(task.ctx.workDir, "codex-"));
    const lastMessage = path.join(tmp, "last.txt");
    const box = await openAgentBox(cfg, "codex", mcpServerCommand(task.role, task.ctx.root, task.stateRoot));
    const { command, args: mcpArgs } = box.mcp;
    let cd = task.ctx.root;
    if (task.role !== "fix" && hasIgnoreRules(task.ctx.root)) {
      cd = path.join(tmp, "view");
      const v = materializeVisible(task.ctx.root, cd);
      log.debug(`codex view: ${v.files} visible files (${v.skipped} skipped)`);
    }
    try {
      const args = [
        "exec",
        "--sandbox",
        task.role === "fix" ? "workspace-write" : "read-only",
        "--skip-git-repo-check",
        "--cd",
        cd,
        "--output-last-message",
        lastMessage,
        "-c",
        `mcp_servers.levi.command=${toml(command)}`,
        "-c",
        `mcp_servers.levi.args=[${mcpArgs.map(toml).join(",")}]`,
      ];
      if (cfg.backends.codex.model) args.push("--model", cfg.backends.codex.model);
      // codex exec has no separate system prompt flag: role instructions go first.
      args.push(`${task.system}\n\n---\n\n${task.prompt}`);
      const r = await box.run(args, {
        cwd: cd,
        timeoutMs: 45 * 60_000,
        keepEnv: Object.keys(process.env).filter((k) => k.startsWith("OPENAI_") || k.startsWith("CODEX_")),
      }, { cwd: cd, access: task.role === "fix" ? "write" : "read", scratch: [tmp] });
      let text = "";
      try {
        text = readFileSync(lastMessage, "utf8");
      } catch {
        /* fall through */
      }
      if (!text && r.exitCode !== 0) throw new Error(`codex exec failed (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-800)}`);
      return { text, backend: "codex" };
    } finally {
      box.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  },
};
