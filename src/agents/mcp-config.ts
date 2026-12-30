import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { Role } from "../tools/registry.js";
import { mcpEventArgs } from "../util/events.js";

/**
 * How to start this same levi binary as an MCP server for a role.
 * Works both for the built CLI and for `tsx src/cli.ts` (execArgv carries the loader).
 */
export function mcpServerCommand(role: Role, workRoot: string, stateRoot: string, opts: { all?: boolean; maxTurns?: number; ready?: string } = {}): { command: string; args: string[] } {
  const entry = process.argv[1];
  if (!entry) throw new Error("cannot locate the levi entry point");
  return {
    command: process.execPath,
    // The event-log args make the server's tool calls show up in this run's log (and live with --debug).
    args: [
      ...process.execArgv,
      entry,
      "mcp",
      "--role",
      role,
      "--root",
      workRoot,
      "--state",
      stateRoot,
      ...(opts.all ? ["--all"] : []),
      ...(opts.maxTurns ? ["--max-turns", String(opts.maxTurns)] : []),
      ...(opts.ready ? ["--ready", opts.ready] : []),
      ...mcpEventArgs(),
    ],
  };
}

/** Temporary MCP config file for CLI backends; call cleanup() when done. */
export function writeMcpConfig(workDir: string, { command, args }: { command: string; args: string[] }): { dir: string; file: string; cleanup: () => void } {
  const dir = mkdtempSync(path.join(workDir, "mcp-"));
  const file = path.join(dir, "mcp.json");
  writeFileSync(file, JSON.stringify({ mcpServers: { levi: { type: "stdio", command, args } } }, null, 2));
  return { dir, file, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}
