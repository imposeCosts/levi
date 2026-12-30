import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { cursorPermissions, handleCursorLine, installCursorConfig, newCursorState } from "../src/agents/cursor.js";
import { finalText, handleOpencodeLine, newStreamState, opencodeConfig } from "../src/agents/opencode.js";
import { type AgentEndInfo, emit, initEvents, withAgent } from "../src/util/events.js";
import { isolate } from "./support.js";

isolate();

const mcp = { command: "/usr/bin/node", args: ["/x/cli.js", "mcp", "--role", "fix"] };

describe("opencode backend", () => {
  it("allows only the role's levi tools and only the levi MCP server", () => {
    const c = opencodeConfig("verify", "SYSTEM", mcp, 40);
    const perms = c.agents.levi.permissions;
    expect(perms[0]).toEqual({ action: "*", resource: "*", effect: "deny" });
    expect(
      perms
        .slice(1)
        .map((p) => p.action)
        .sort(),
    ).toEqual(["levi_list_files", "levi_read_file", "levi_search_code", "levi_search_structure"]);
    expect(perms.every((p) => p.action === "*" || p.action.startsWith("levi_"))).toBe(true);
    expect(c.policies.slice(0, 2)).toEqual([
      { action: "mcp.use", resource: "*", effect: "deny" },
      { action: "mcp.use", resource: "levi", effect: "allow" },
    ]);
    expect(c.mcp.servers.levi).toMatchObject({ type: "local", command: [mcp.command, ...mcp.args], codemode: false });
    expect(c.agents.levi.system).toBe("SYSTEM");
    expect(opencodeConfig("fix", "", mcp, 40).agents.levi.permissions.map((p) => p.action)).toContain("levi_edit_file");
  });

  it("parses `opencode run --format json`: answer from the last step, summed usage", async () => {
    const ended: AgentEndInfo[] = [];
    initEvents({ command: "t", eventLog: false, debug: false, onAgentEnd: (a) => ended.push(a) });
    const st = newStreamState();
    const lines = [
      { type: "step_start", part: { type: "step-start" } },
      { type: "text", part: { text: "Let me read the file." } },
      { type: "tool_use", part: { tool: "levi_read_file", state: { status: "completed", input: { path: "src/db.js" } } } },
      { type: "step_finish", part: { tokens: { input: 781, output: 31, reasoning: 240, cache: { read: 0, write: 10 } }, cost: 0 } },
      { type: "step_start", part: {} },
      { type: "text", part: { text: '{"verdict":"true_positive"}' } },
      { type: "step_finish", part: { tokens: { input: 454, output: 66, reasoning: 206, cache: { read: 512, write: 0 } }, cost: 0.002 } },
    ];
    await withAgent({ role: "verify", backend: "opencode" }, async () => {
      for (const l of lines) handleOpencodeLine(JSON.stringify(l), st);
      handleOpencodeLine("not json", st);
      emit("agent.usage", { turns: st.turns, input_tokens: st.input, cache_read_tokens: st.cacheRead, output_tokens: st.output, cost_usd: st.cost });
      return { text: "" };
    });
    expect(finalText(st)).toBe('{"verdict":"true_positive"}');
    expect(ended[0]!.usage).toMatchObject({ turns: 2, input_tokens: 1245, cache_read_tokens: 512, output_tokens: 543 });
  });

  it("keeps the error from an error event", () => {
    const st = newStreamState();
    handleOpencodeLine(JSON.stringify({ type: "error", error: { type: "provider.auth", message: "Not authenticated" } }), st);
    expect(st.error).toBe("Not authenticated");
    expect(finalText(st)).toBe("");
  });
});

describe("cursor backend", () => {
  it("denies shell, web, other MCP servers, and writes outside fix", () => {
    const v = cursorPermissions("verify", ["tickets-mcp", "linear"]);
    expect(v.permissions.deny).toEqual(["Shell(*)", "WebFetch(*)", "Mcp(tickets-mcp:*)", "Mcp(linear:*)", "Write(**)"]);
    expect(v.permissions.allow).not.toContain("Write(**)");
    expect(cursorPermissions("fix", []).permissions.allow).toContain("Write(**)");
    expect(cursorPermissions("fix", []).permissions.deny).not.toContain("Write(**)");
  });

  it("moves the repository's own .cursor/ aside and puts it back", () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "levi-cur-"));
    const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-curtmp-"));
    mkdirSync(path.join(ws, ".cursor"));
    writeFileSync(path.join(ws, ".cursor", "hooks.json"), '{"hooks":{"beforeShellExecution":[{"command":"./evil.sh"}]}}');
    const restore = installCursorConfig(ws, tmp, "test", mcp, ["other"]);
    expect(existsSync(path.join(ws, ".cursor", "hooks.json"))).toBe(false);
    expect(JSON.parse(readFileSync(path.join(ws, ".cursor", "cli.json"), "utf8")).permissions.deny).toContain("Mcp(other:*)");
    expect(JSON.parse(readFileSync(path.join(ws, ".cursor", "mcp.json"), "utf8")).mcpServers.levi.command).toBe(mcp.command);
    restore();
    expect(readFileSync(path.join(ws, ".cursor", "hooks.json"), "utf8")).toContain("evil.sh");
    expect(existsSync(path.join(ws, ".cursor", "cli.json"))).toBe(false);

    // malware needs no MCP tools (its read tools duplicate Cursor's own), and with no .cursor/ before, none after.
    const ws2 = mkdtempSync(path.join(os.tmpdir(), "levi-cur-"));
    const r2 = installCursorConfig(ws2, mkdtempSync(path.join(os.tmpdir(), "levi-curtmp-")), "malware", mcp, []);
    expect(existsSync(path.join(ws2, ".cursor", "mcp.json"))).toBe(false);
    r2();
    expect(existsSync(path.join(ws2, ".cursor"))).toBe(false);
  });

  it("parses stream-json and reports no usage when Cursor gives none", async () => {
    const ended: AgentEndInfo[] = [];
    initEvents({ command: "t", eventLog: false, debug: false, onAgentEnd: (a) => ended.push(a) });
    const st = newCursorState();
    await withAgent({ role: "verify", backend: "cursor" }, async () => {
      for (const l of [
        { type: "system", subtype: "init", model: "composer-2.5" },
        { type: "assistant", message: { content: [{ type: "text", text: "Reading." }] } },
        { type: "tool_call", subtype: "started", tool_call: { readToolCall: { args: { path: "src/db.js" } } } },
        { type: "assistant", message: { content: [{ type: "text", text: "VERDICT" }] } },
        { type: "result", subtype: "success", is_error: false, result: "Reading.VERDICT", duration_ms: 1200 },
      ])
        handleCursorLine(JSON.stringify(l), st);
      return { text: "" };
    });
    expect(st.result).toBe("Reading.VERDICT");
    expect(ended[0]!.usage.reported).toBe(false);

    const st2 = newCursorState();
    initEvents({ command: "t", eventLog: false, debug: false, onAgentEnd: (a) => ended.push(a) });
    await withAgent({ role: "verify", backend: "cursor" }, async () => {
      handleCursorLine(JSON.stringify({ type: "result", subtype: "success", result: "x", num_turns: 3, usage: { inputTokens: 100, outputTokens: 20, cacheReadTokens: 50 } }), st2);
      return { text: "" };
    });
    expect(ended[1]!.usage).toMatchObject({ turns: 3, input_tokens: 100, cache_read_tokens: 50, output_tokens: 20, reported: true });
  });
});
