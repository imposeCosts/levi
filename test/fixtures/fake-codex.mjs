// A stand-in for the user's `codex`, for the real ACP adapter: `codex app-server`, reduced to what
// the adapter needs for one turn, as recorded with Codex 0.178.0. CODEX_FAKE is the file that gets
// what it was started with and sent; CODEX_SCENARIO says how it behaves.
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const args = process.argv.slice(2);
const has = (s) => (process.env.CODEX_SCENARIO ?? "").split(",").includes(s);
const note = (o) => appendFileSync(process.env.CODEX_FAKE, `${JSON.stringify(o)}\n`);
const print = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const threadId = "01a2c150-b5cf-76c3-b726-2d37986da567";
const turn = { id: "turn1", items: [], itemsView: "notLoaded", status: "inProgress", error: null };
const model = (id) => ({ id, model: id, displayName: id, description: "", hidden: false, supportedReasoningEfforts: [{ reasoningEffort: "medium", description: "" }], defaultReasoningEffort: "medium", inputModalities: ["text"], isDefault: id === "m1" });
const config = { model: "m1", model_provider: "openai", approval_policy: "never", sandbox_mode: "read-only", mcp_servers: {}, features: {} };

note({ args, cwd: process.cwd(), mode: process.env.INITIAL_AGENT_MODE, config: process.env.CODEX_CONFIG && JSON.parse(process.env.CODEX_CONFIG) });
if (args[0] === "mcp") print([{ name: "github" }]);
if (args[0] === "exec") print({ type: "item.completed", item: { type: "agent_message", text: "from the command line" } });

const answers = {
  initialize: () => ({ userAgent: "codex/0.178.0", codexHome: "/tmp", platformFamily: "unix", platformOs: "linux" }),
  "experimentalFeature/list": () => ({ data: [], nextCursor: null }),
  "config/read": () => ({ config, origins: {}, layers: [] }),
  "account/read": () => ({ account: has("auth") ? null : { type: "apiKey" }, requiresOpenaiAuth: true }),
  "permissionProfile/list": () => ({ data: [":read-only", ":workspace", ":danger-full-access"].map((id) => ({ id, description: null, allowed: true })), nextCursor: null }),
  "configRequirements/read": () => ({ requirements: null }),
  "thread/start": (p) => ({ thread: { id: threadId, sessionId: threadId, turns: [], cwd: p.cwd, status: { type: "idle" }, ephemeral: false, historyMode: "legacy", parentThreadId: null }, model: "m1", modelProvider: "openai", cwd: p.cwd, approvalPolicy: "never", sandbox: { type: "readOnly", networkAccess: false }, reasoningEffort: "medium" }),
  "model/list": () => ({ data: [model("m1"), model("m2")], nextCursor: null }),
  "skills/list": () => ({ data: [] }),
  "thread/backgroundTerminals/list": () => ({ data: [], nextCursor: null }),
  "turn/start": () => ({ turn }),
};

function play() {
  const on = (method, params) => print({ method, params: { threadId, turnId: turn.id, ...params } });
  const item = (i) => (on("item/started", { item: i }), i.text && on("item/agentMessage/delta", { itemId: i.id, delta: i.text }), on("item/completed", { item: i }));
  on("turn/started", { turn });
  if (has("limit")) {
    const error = { message: "You've hit your usage limit.", codexErrorInfo: "usageLimitExceeded", additionalDetails: null };
    on("error", { error, willRetry: false });
    return on("turn/completed", { turn: { ...turn, status: "failed", error } });
  }
  on("warning", { message: "Model metadata for `m2` not found." });
  item({ type: "mcpToolCall", id: "c0", server: "levi", tool: "read_file", status: "completed", arguments: { path: "a.js" }, result: { content: [{ type: "text", text: "x" }] }, error: null });
  item({ type: "agentMessage", id: "i1", text: "the answer", phase: null });
  const used = { totalTokens: 107, inputTokens: 100, cachedInputTokens: 40, cacheWriteInputTokens: 0, outputTokens: 7, reasoningOutputTokens: 0 };
  on("thread/tokenUsage/updated", { tokenUsage: { total: used, last: used, modelContextWindow: 1000 } });
  on("turn/completed", { turn: { ...turn, status: "completed" } });
}

if (args[0] === "app-server")
  createInterface({ input: process.stdin }).on("line", (line) => {
    const m = JSON.parse(line);
    note(m);
    if (m.id === undefined || !m.method) return;
    print({ id: m.id, result: answers[m.method]?.(m.params) ?? {} });
    if (m.method === "turn/start") play();
  });
