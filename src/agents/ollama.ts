import { z } from "zod";
import { callTool, toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import type { Backend } from "./backend.js";

interface Message {
  role: string;
  content: string;
  thinking?: string;
  tool_calls?: Array<{ function: { name: string; arguments: Record<string, unknown> } }>;
  tool_name?: string;
}

interface ChatReply {
  message: Message;
  done_reason?: string;
  prompt_eval_count?: number;
  eval_count?: number;
}

/** As in Ollama's own settings: "gpu", "gpu:11434" and "https://…" all work. */
export function ollamaUrl(host: string, endpoint: string): string {
  const bare = !host.includes("://");
  const u = new URL(bare ? `http://${host.startsWith(":") ? "127.0.0.1" : ""}${host}` : host);
  // URL drops ":80" as the default of http, so look at what was written.
  if (bare && !u.port && !/:80(\/|$)/.test(host)) u.port = "11434";
  return `${u.origin}${u.pathname.replace(/\/$/, "")}/api/${endpoint}`;
}

/** One request to Ollama's API. Throws with what the server said when it refuses. fetch itself gives up when no answer starts within 5 minutes. */
async function ask<T>(host: string, endpoint: string, init: RequestInit = {}): Promise<T> {
  const url = ollamaUrl(host, endpoint);
  const key = new URL(url).origin === "https://ollama.com" ? process.env.OLLAMA_API_KEY : undefined;
  // A redirect could take the code in a prompt to another address.
  const res = await fetch(url, { ...init, redirect: "error", headers: { "content-type": "application/json", accept: "application/json", ...(key && { authorization: `Bearer ${key}` }) } });
  const text = await res.text();
  if (res.ok) return JSON.parse(text) as T;
  let why = text;
  try {
    why = String((JSON.parse(text) as { error?: unknown }).error ?? text);
  } catch {
    /* not JSON */
  }
  throw new Error(`ollama: ${why.trim().slice(0, 500) || res.statusText || "no reason given"} (${res.status})`);
}

/**
 * Local model through Ollama, for offline or air-gapped use. Smaller local
 * models produce weaker patches; levi's rescan, tests and blind review
 * still gate everything they write.
 */
export const ollamaBackend: Backend = {
  name: "ollama",

  async unavailable(cfg) {
    const o = cfg.backends.ollama;
    try {
      const { models } = await ask<{ models: Array<{ name: string }> }>(o.host, "tags", { signal: AbortSignal.timeout(10_000) });
      const want = o.model.includes(":") ? o.model : `${o.model}:`;
      if (!models.some((m) => m.name === o.model || m.name.startsWith(want))) {
        return `model ${o.model} not pulled (ollama pull ${o.model})`;
      }
      return null;
    } catch {
      return `ollama not reachable at ${o.host}`;
    }
  },

  async run(task) {
    const o = task.ctx.cfg.backends.ollama;
    const defs = toolsFor(task.role, { cfg: task.ctx.cfg });
    const tools = defs.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters: z.toJSONSchema(t.schema),
      },
    }));
    const messages: Message[] = [
      { role: "system", content: task.system },
      { role: "user", content: task.prompt },
    ];

    for (let i = 0; i < o.maxIterations; i++) {
      const res = await ask<ChatReply>(o.host, "chat", { method: "POST", body: JSON.stringify({ model: o.model, messages, tools, stream: false }) });
      messages.push(res.message);
      if (res.message.thinking) emit("agent.thinking", { text: res.message.thinking });
      if (res.message.content) emit("agent.text", { text: res.message.content });
      emit("agent.usage", { turns: i + 1, model: o.model, input_tokens: res.prompt_eval_count, output_tokens: res.eval_count, stop_reason: res.done_reason });
      const calls = res.message.tool_calls ?? [];
      if (calls.length === 0) return { text: res.message.content, backend: "ollama" };
      for (const call of calls) {
        const def = defs.find((d) => d.name === call.function.name);
        const out = def ? await callTool(task.ctx, def, call.function.arguments) : { text: `unknown tool ${call.function.name}`, isError: true };
        messages.push({ role: "tool", content: out.isError ? `ERROR: ${out.text}` : out.text, tool_name: call.function.name });
      }
    }
    const last = messages.at(-1);
    return { text: `${last?.role === "assistant" ? last.content : ""}\n[stopped after ${o.maxIterations} iterations]`, backend: "ollama" };
  },
};
