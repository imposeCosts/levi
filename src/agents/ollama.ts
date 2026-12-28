import { Ollama, type Message, type Tool } from "ollama";
import { z } from "zod";
import { callTool, toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import type { Backend } from "./backend.js";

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
      const client = new Ollama({ host: o.host });
      const { models } = await client.list();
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
    const client = new Ollama({ host: o.host });
    const defs = toolsFor(task.role, { cfg: task.ctx.cfg });
    const tools: Tool[] = defs.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters: z.toJSONSchema(t.schema) as Tool["function"]["parameters"],
      },
    }));
    const messages: Message[] = [
      { role: "system", content: task.system },
      { role: "user", content: task.prompt },
    ];

    for (let i = 0; i < o.maxIterations; i++) {
      const res = await client.chat({ model: o.model, messages, tools, stream: false });
      messages.push(res.message);
      if (res.message.thinking) emit("agent.thinking", { text: res.message.thinking });
      if (res.message.content) emit("agent.text", { text: res.message.content });
      emit("agent.usage", { turns: i + 1, model: o.model, input_tokens: res.prompt_eval_count, output_tokens: res.eval_count, stop_reason: res.done_reason });
      const calls = res.message.tool_calls ?? [];
      if (calls.length === 0) return { text: res.message.content, backend: "ollama" };
      for (const call of calls) {
        const def = defs.find((d) => d.name === call.function.name);
        const out = def
          ? await callTool(task.ctx, def, call.function.arguments)
          : { text: `unknown tool ${call.function.name}`, isError: true };
        messages.push({ role: "tool", content: out.isError ? `ERROR: ${out.text}` : out.text, tool_name: call.function.name });
      }
    }
    const last = messages.at(-1);
    return { text: `${last?.role === "assistant" ? last.content : ""}\n[stopped after ${o.maxIterations} iterations]`, backend: "ollama" };
  },
};
