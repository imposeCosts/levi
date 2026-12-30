// A scripted ACP agent, run as a real process. The scenario is the first argument; what it was
// sent goes, one JSON message per line, to the file in the second.
import { appendFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [scenario, record] = process.argv.slice(2);
const has = (s) => scenario.split(",").includes(s);
const send = (m) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
const update = (u, sessionId = "s1") => send({ method: "session/update", params: { sessionId, update: u } });
const say = (text, sessionId) => update({ sessionUpdate: "agent_message_chunk", content: { type: "text", text } }, sessionId);
const fail = (id, code, message, data) => send({ id, error: { code, message, data } });
const state = {
  modes: { currentModeId: "agent", availableModes: [{ id: "agent", name: "Agent" }, { id: "ask", name: "Ask" }, ...(has("default-mode") ? [{ id: "default", name: "Default" }] : [])] },
  // As opencode does it: modes only as a config option.
  configOptions: [...(has("levi") ? [{ id: "how", name: "Mode", category: "mode", type: "select", currentValue: "build", options: [{ value: "build", name: "Build" }, { value: "levi", name: "levi" }] }] : []), { id: "llm", name: "Model", category: "model", type: "select", currentValue: "a", options: [{ value: "a", name: "A" }, { value: "b", name: "B" }] }],
};
let prompting;
let ready = false;

const on = {
  initialize: (id) =>
    send({ id, result: { protocolVersion: has("v9") ? 9 : 1, agentCapabilities: { loadSession: has("load"), sessionCapabilities: { ...(has("resume") ? { resume: {} } : {}), ...(has("delete") ? { delete: {} } : {}) } } } }),
  "session/new": (id) => {
    // As Grok does it: the session is there before its MCP servers are.
    const status = (name, s) => send({ method: "_x.ai/mcp/server_status", params: { name, status: s } });
    if (has("mcp-late") || has("mcp-never")) status("other", "ready");
    if (has("mcp-late")) setTimeout(() => ((ready = true), status("levi", "ready")), 150);
    // As opencode does it: it starts the server from its config, and says nothing about it.
    const command = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT ?? "{}").mcp?.servers?.levi?.command ?? [];
    const file = command[command.indexOf("--ready") + 1];
    if (command.includes("--ready")) setTimeout(() => ((ready = true), writeFileSync(file, "")), has("slow-tools") ? 150 : 0);
    on.new(id);
  },
  new: (id) => (has("auth") ? fail(id, -32000, "Authentication required") : has("hang-start") ? undefined : send({ id, result: { sessionId: "s1", ...(has("bare") ? {} : state) } })),
  "session/resume": (id) => (has("gone") ? fail(id, -32002, "Resource not found") : send({ id, result: state })),
  "session/load": (id) => {
    say("an old answer");
    send({ id, result: state });
  },
  "session/delete": (id) => send({ id, result: {} }),
  "session/set_mode": (id) => send({ id, result: {} }),
  "session/set_config_option": (id, p) => {
    if (!has("deaf")) state.configOptions.find((o) => o.id === p.configId).currentValue = p.value;
    send({ id, result: { configOptions: state.configOptions } });
  },
  "session/cancel": () => {
    if (!has("stubborn")) send({ id: prompting, result: { stopReason: "cancelled" } });
  },
  "session/prompt": (id) => {
    prompting = id;
    if ((has("mcp-late") || has("slow-tools")) && !ready) return fail(id, -32603, "prompted before levi's tools were there");
    if (has("hang")) return;
    if (has("crash")) {
      process.stderr.write("boom: out of cheese\n");
      process.exit(3);
    }
    if (has("limit-error")) return fail(id, -32603, "Internal error", { errorKind: "rate_limit", details: "try later" });
    if (has("limit-text")) {
      say("You've hit your 5-hour limit · resets 5:40pm");
      return send({ id, result: { stopReason: "end_turn" } });
    }
    if (has("refusal")) return send({ id, result: { stopReason: "refusal" } });
    if (has("ask")) {
      const options = [{ optionId: "yes", name: "Allow", kind: "allow_once" }, { optionId: "always-no", name: "Never", kind: "reject_always" }];
      if (!has("no-reject")) options.push({ optionId: "no", name: "Reject", kind: "reject_once" });
      return send({ id: "p1", method: "session/request_permission", params: { sessionId: "s1", toolCall: { toolCallId: "t9", title: "levi: read_file" }, options } });
    }
    if (has("raw")) send({ method: "_fake/raw", params: { hello: 1 } });
    process.stdout.write("not json\n");
    update({ sessionUpdate: "agent_thought_chunk", content: { type: "text", text: "hm" } });
    say("let me ");
    say("look");
    say("a subagent speaks", "child");
    update({ sessionUpdate: "tool_call", toolCallId: "t1", title: "read_file", rawInput: {} });
    update({ sessionUpdate: "tool_call_update", toolCallId: "t1", rawInput: { path: "a.js" } });
    update({ sessionUpdate: "tool_call_update", toolCallId: "t1", status: "completed" });
    say("the ");
    say("answer");
    if (!has("silent")) update({ sessionUpdate: "usage_update", used: 250, size: 1000, cost: { amount: 0.5, currency: "USD" } });
    if (has("grok-usage")) return send({ id, result: { stopReason: "end_turn", _meta: { usage: { inputTokens: 100, cachedReadTokens: 40, outputTokens: 7, numTurns: 3, costUsdTicks: 25_000_000_000, ...(has("partial") ? { costIsPartial: true } : {}) } } } });
    send({ id, result: { stopReason: "end_turn", ...(has("silent") ? {} : { usage: { totalTokens: 21, inputTokens: 10, outputTokens: 5, cachedReadTokens: 4, cachedWriteTokens: 2, ...(has("thoughts") ? { thoughtTokens: 3 } : {}) } }) } });
  },
};

createInterface({ input: process.stdin }).on("line", (line) => {
  appendFileSync(record, `${line}\n`);
  const m = JSON.parse(line);
  if (m.id === "p1") {
    say(`outcome ${JSON.stringify(m.result.outcome)}`);
    return send({ id: prompting, result: { stopReason: "end_turn" } });
  }
  on[m.method]?.(m.id, m.params);
});
// A stubborn agent stays when its input closes, and ignores SIGTERM.
if (has("stubborn")) {
  process.on("SIGTERM", () => {});
  setInterval(() => {}, 1000);
}
