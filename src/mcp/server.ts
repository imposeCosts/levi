import { writeFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ProjectState } from "../config/state.js";
import { callTool, type Role, type ToolContext, toolsFor } from "../tools/registry.js";
import { closeCveMcp } from "../knowledge/cve-mcp.js";
import { Pace } from "./pace.js";
import { cloneTestCommand } from "../fix/run-tests.js";
import { VERSION } from "../util/version.js";

/**
 * stdio MCP server exposing one role's tools. Claude Code and Codex start it
 * with `levi mcp --role <role> --root <worktree> --state <repo>`; their own
 * read/edit tools cover the rest, so those are not duplicated here unless
 * --all is passed (e.g. when you plug levi into another MCP client).
 */
export async function startMcpServer(opts: { role: Role; root: string; stateRoot: string; all?: boolean; maxTurns?: number; ready?: string }): Promise<void> {
  const state = new ProjectState(opts.stateRoot);
  state.ensure();
  const cfg = state.config();
  cfg.fix.testCommand = cloneTestCommand(opts.stateRoot, cfg);
  const ctx: ToolContext = {
    root: opts.root,
    cfg,
    depPolicy: state.depPolicy(),
    workDir: state.workDir,
  };

  const pace = new Pace(opts.maxTurns);
  const server = new McpServer({ name: "levi", version: VERSION });
  for (const tool of toolsFor(opts.role, { excludeBuiltinEquivalents: !opts.all, cfg })) {
    server.registerTool(tool.name, { description: tool.description, inputSchema: tool.schema }, async (input: unknown) => {
      const note = pace.before(tool.name, input);
      const r = await callTool(ctx, tool, input).finally(() => pace.after());
      return { content: [{ type: "text" as const, text: r.text }, ...(note ? [{ type: "text" as const, text: note }] : [])], isError: r.isError };
    });
  }
  // A cve-mcp-server started for this client must not keep this process running after it.
  process.stdin.once("end", () => void closeCveMcp());
  const transport = new StdioServerTransport();
  const { ready } = opts;
  if (ready) {
    // Tells levi that the agent has the list of tools.
    const send = transport.send.bind(transport);
    transport.send = async (m) => {
      await send(m);
      if ("result" in m && Array.isArray(m.result.tools)) writeFileSync(ready, "");
    };
  }
  await server.connect(transport);
}
