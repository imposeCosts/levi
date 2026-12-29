// Stands in for the `claude` program behind the real ACP adapter: records how it is started and
// what it is told, and answers as Claude Code's stream-json protocol does. No model.
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";

if (process.argv.includes("--version")) {
  console.log(`${process.env.FAKE_CLAUDE_VERSION ?? "2.1.358"} (Claude Code)`);
  process.exit(0);
}
if (process.argv[2] === "auth") {
  console.log('{"loggedIn":true}');
  process.exit(0);
}
const file = process.env.CLAUDE_FAKE_RECORD;
const record = (o) => appendFileSync(file, `${JSON.stringify(o)}\n`);
const reply = existsSync(`${file}.reply`) ? JSON.parse(readFileSync(`${file}.reply`, "utf8")) : {};
const send = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const arg = (n) => process.argv[process.argv.indexOf(n) + 1];
const id = process.argv.includes("--session-id") ? arg("--session-id") : process.argv.includes("--resume") ? arg("--resume") : "11111111-1111-4111-8111-111111111111";
const usage = { input_tokens: 100, cache_creation_input_tokens: 0, cache_read_input_tokens: 0, output_tokens: 150 };
record({ argv: process.argv.slice(2), cwd: process.cwd() });
// The command line, without the adapter.
if (process.argv[2] === "-p") {
  send({ type: "result", subtype: "success", session_id: id, num_turns: 1, result: "from the command line", usage, modelUsage: {} });
  process.exit(0);
}

createInterface({ input: process.stdin }).on("line", (line) => {
  const m = JSON.parse(line);
  record({ got: m });
  if (m.type === "control_request") {
    const model = { value: "default", displayName: "Default", description: "", supportsEffort: false };
    const response = m.request.subtype === "initialize" ? { commands: [], agents: [], models: [model, { ...model, value: "sonnet", displayName: "Sonnet" }], account: {}, output_style: "default", available_output_styles: ["default"], claude_code_version: "2.1.358", mcp_servers_applied: true, settings_applied: true } : {};
    return send({ type: "control_response", response: { subtype: "success", request_id: m.request_id, response } });
  }
  if (m.type !== "user") return;
  const base = { session_id: id, parent_tool_use_id: null };
  send({ type: "system", subtype: "init", uuid: crypto.randomUUID(), session_id: id, model: "sonnet", tools: ["mcp__levi__read_file"], mcp_servers: [{ name: "levi", status: "connected" }], cwd: process.cwd(), permissionMode: "default", slash_commands: [], apiKeySource: "none", claude_code_version: "2.1.358", output_style: "default", skills: [], plugins: [] });
  send({ ...m, ...base, isReplay: true });
  send({ type: "assistant", uuid: crypto.randomUUID(), ...base, message: { id: "msg_1", type: "message", role: "assistant", model: "sonnet", content: [{ type: "text", text: "the answer" }], stop_reason: "end_turn", stop_sequence: null, usage } });
  send({ type: "result", subtype: "success", uuid: crypto.randomUUID(), session_id: id, is_error: false, duration_ms: 1, duration_api_ms: 1, num_turns: 2, result: "the answer", stop_reason: "end_turn", total_cost_usd: 0.5, usage, modelUsage: { sonnet: { inputTokens: 100, outputTokens: 150, cacheReadInputTokens: 0, cacheCreationInputTokens: 0, webSearchRequests: 0, costUSD: 0.5, contextWindow: 1000, maxOutputTokens: 100 } }, permission_denials: [], ...reply });
  send({ type: "system", subtype: "session_state_changed", state: "idle", uuid: crypto.randomUUID(), session_id: id });
});
