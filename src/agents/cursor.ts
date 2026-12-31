import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Role } from "../tools/registry.js";
import { toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import { which } from "../util/exec.js";
import { hasIgnoreRules, materializeVisible } from "../util/gitignore.js";
import { log } from "../util/log.js";
import type { Backend } from "./backend.js";
import { lockedDown, mountsFor } from "./lockdown.js";
import { mcpServerCommand } from "./mcp-config.js";
import { openAgentBox, type SandboxMounts } from "./sandbox.js";
import { limitNotice } from "./usage-limit.js";

/** Roles that only read: Cursor runs them in its read-only "ask" mode. */
const READ_ONLY: Role[] = ["verify", "review", "plan", "chat", "malware", "tooling", "reachability", "pipeline", "hunt", "browser"];

/**
 * Shells out to the user's own Cursor CLI (`cursor-agent -p`, their Cursor
 * login or CURSOR_API_KEY). Cursor's built-in read/search tools cannot be
 * switched off, so this follows the Codex model:
 *
 * - every role except `fix` runs in a copy of the repo holding only the files
 *   git does not ignore; `fix` runs in levi's worktree (checked out from
 *   HEAD, so no ignored files either);
 * - read-only roles run with `--mode ask`;
 * - no `--force` (shell commands are not auto-approved) and no
 *   `--approve-mcps`: only the levi MCP server is approved, for this
 *   workspace, with `cursor-agent mcp enable levi`;
 * - the workspace gets levi's own .cursor/cli.json (deny shell, web fetch,
 *   every other MCP server from ~/.cursor/mcp.json, and writes for roles that
 *   must not write) and .cursor/mcp.json. The repository's own .cursor/ is
 *   moved aside for the run (its hooks.json could run commands, its cli.json
 *   could allow them) and put back afterwards.
 *
 * Without the lockdown (`agents.lockdown`) the shell and the web are not denied: Cursor's own rules
 * decide. The rest stays.
 *
 * Cursor's permission files are a second layer, not the wall: the wall is the
 * filtered copy, ask mode and the missing --force.
 */
export const cursorBackend: Backend = {
  name: "cursor",

  async unavailable() {
    return (await which("cursor-agent")) ? null : "`cursor-agent` not on PATH";
  },

  async run(task) {
    const { cfg } = task.ctx;
    const cur = cfg.backends.cursor;
    const tmp = mkdtempSync(path.join(task.ctx.workDir, "cursor-"));
    let ws = task.ctx.root;
    if (task.role !== "fix" && hasIgnoreRules(task.ctx.root)) {
      ws = path.join(tmp, "view");
      const v = materializeVisible(task.ctx.root, ws);
      log.debug(`cursor view: ${v.files} visible files (${v.skipped} skipped)`);
    }
    const box = await openAgentBox(cfg, "cursor-agent", mcpServerCommand(task.role, task.ctx.root, task.stateRoot), lockedDown(task));
    const restore = installCursorConfig(ws, tmp, task.role, box.mcp, otherMcpServers(), lockedDown(task));
    // Only `fix` edits its working directory; elsewhere it is a copy, which Cursor must not change either.
    const mounts: SandboxMounts = !lockedDown(task) && task.role === "fix" ? mountsFor(task, ws) : { cwd: ws, access: task.role === "fix" ? "write" : "read" };
    try {
      const env = { keepEnv: [...Object.keys(process.env).filter((k) => k.startsWith("CURSOR_")), ...cur.passEnv] };
      if (toolsFor(task.role, { excludeBuiltinEquivalents: true, cfg }).length) {
        const ok = await box.run(["mcp", "enable", "levi"], { cwd: ws, timeoutMs: 60_000, ...env }, mounts);
        if (ok.exitCode !== 0) log.warn(`cursor: could not approve the levi MCP server: ${(ok.stderr || ok.stdout).slice(-300)}`);
      }
      const args = ["-p", "--output-format", "stream-json", "--trust", "--workspace", ws];
      if (READ_ONLY.includes(task.role)) args.push("--mode", "ask");
      if (cur.model) args.push("--model", cur.model);
      // No system prompt flag: role instructions go first, as with Codex.
      args.push(`${task.system}\n\n---\n\n${task.prompt}`);

      const st = newCursorState();
      const r = await box.run(args, { cwd: ws, timeoutMs: 45 * 60_000, onStdoutLine: (l) => handleCursorLine(l, st), ...env }, mounts);
      if (!st.seen) for (const line of r.stdout.split("\n")) handleCursorLine(line, st);
      const text = (st.result ?? st.texts.join("\n")).trim();
      // A spent usage limit arrives as subtype "limit" (with or without text) or as the
      // notice text on a successful result: throw it so the router falls back.
      if (st.subtype === "limit") throw new Error(`cursor-agent: ${text || "usage limit reached"}`);
      const notice = limitNotice(text);
      if (notice) throw new Error(notice);
      if (st.isError && !text) throw new Error(`cursor-agent failed: ${st.subtype ?? "error"}`);
      if (!text && r.exitCode !== 0) throw new Error(`cursor-agent failed (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-800)}`);
      return { text, backend: "cursor" };
    } finally {
      box.close();
      restore();
      rmSync(tmp, { recursive: true, force: true });
    }
  },
};

/** MCP server names from the user's global Cursor config, to deny their tools. Names only. */
function otherMcpServers(): string[] {
  try {
    const j = JSON.parse(readFileSync(path.join(os.homedir(), ".cursor", "mcp.json"), "utf8")) as { mcpServers?: Record<string, unknown> };
    return Object.keys(j.mcpServers ?? {}).filter((n) => n !== "levi");
  } catch {
    return [];
  }
}

export function cursorPermissions(role: Role, otherServers: string[], locked = true): { permissions: { allow: string[]; deny: string[] } } {
  const deny = [...(locked ? ["Shell(*)", "WebFetch(*)"] : []), ...otherServers.map((n) => `Mcp(${n}:*)`)];
  if (role !== "fix") deny.push("Write(**)");
  return { permissions: { allow: ["Read(**)", "Mcp(levi:*)", ...(role === "fix" ? ["Write(**)"] : [])], deny } };
}

/** Put levi's .cursor/ in place (moving the workspace's own aside); returns the undo. */
export function installCursorConfig(ws: string, tmp: string, role: Role, mcp: { command: string; args: string[] }, otherServers: string[], locked = true): () => void {
  const dir = path.join(ws, ".cursor");
  const aside = path.join(tmp, "dot-cursor-original");
  const had = existsSync(dir);
  if (had) renameSync(dir, aside);
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "cli.json"), `${JSON.stringify(cursorPermissions(role, otherServers, locked), null, 2)}\n`);
  if (toolsFor(role, { excludeBuiltinEquivalents: true }).length) {
    writeFileSync(path.join(dir, "mcp.json"), `${JSON.stringify({ mcpServers: { levi: { command: mcp.command, args: mcp.args } } }, null, 2)}\n`);
  }
  return () => {
    rmSync(dir, { recursive: true, force: true });
    if (had) renameSync(aside, dir);
  };
}

// ---------------------------------------------------------------------------
// stream-json: system/init, assistant, tool_call, result
// ---------------------------------------------------------------------------

interface CursorState {
  seen: boolean;
  texts: string[];
  result?: string;
  isError?: boolean;
  subtype?: string;
}

export const newCursorState = (): CursorState => ({ seen: false, texts: [] });

type Usage = Record<string, number | undefined>;
interface CursorEvent {
  type?: string;
  subtype?: string;
  model?: string;
  message?: { content?: Array<{ type?: string; text?: string; thinking?: string }> };
  tool_call?: Record<string, { args?: unknown; result?: unknown; toolName?: string; name?: string }>;
  text?: string;
  result?: string;
  is_error?: boolean;
  duration_ms?: number;
  num_turns?: number;
  usage?: Usage;
  total_cost_usd?: number;
}

const num = (u: Usage, ...keys: string[]) => keys.reduce((n, k) => n + (typeof u[k] === "number" ? u[k]! : 0), 0);

export function handleCursorLine(line: string, st: CursorState): void {
  const s = line.trim();
  if (!s.startsWith("{")) return;
  let e: CursorEvent;
  try {
    e = JSON.parse(s) as CursorEvent;
  } catch {
    return;
  }
  st.seen = true;
  if (e.type === "system" && e.subtype === "init") {
    emit("agent.init", { model: e.model });
  } else if (e.type === "assistant") {
    for (const c of e.message?.content ?? []) {
      if (c.type === "text" && c.text) {
        st.texts.push(c.text);
        emit("agent.text", { text: c.text });
      } else if (c.type === "thinking" && (c.thinking || c.text)) emit("agent.thinking", { text: c.thinking ?? c.text });
    }
  } else if (e.type === "thinking" && e.text) {
    emit("agent.thinking", { text: e.text });
  } else if (e.type === "tool_call" && e.subtype === "started") {
    const [kind, call] = Object.entries(e.tool_call ?? {})[0] ?? [];
    if (kind) emit("agent.tool_use", { tool: call?.toolName ?? call?.name ?? kind.replace(/ToolCall$/, ""), input: call?.args });
  } else if (e.type === "result") {
    st.result = e.result;
    st.isError = e.is_error;
    st.subtype = e.subtype;
    const u = e.usage ?? {};
    const reported = Object.keys(u).length > 0;
    // No usage block at all: say nothing, so the summary shows "usage not reported" rather than zeros.
    if (!reported && e.num_turns === undefined && typeof e.total_cost_usd !== "number") return;
    emit("agent.usage", {
      turns: e.num_turns ?? 0,
      ...(reported
        ? {
            input_tokens: num(u, "input_tokens", "inputTokens", "cache_creation_input_tokens", "cacheWriteTokens"),
            cache_read_tokens: num(u, "cache_read_input_tokens", "cacheReadTokens"),
            output_tokens: num(u, "output_tokens", "outputTokens"),
          }
        : {}),
      ...(typeof e.total_cost_usd === "number" ? { cost_usd: e.total_cost_usd } : {}),
      stop_reason: e.subtype,
    });
  }
}
