import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import Anthropic from "@anthropic-ai/sdk";
import { betaZodTool } from "@anthropic-ai/sdk/helpers/beta/zod";
import { callTool, toolsFor } from "../tools/registry.js";
import { emit } from "../util/events.js";
import type { Backend } from "./backend.js";

/**
 * Calls Claude directly through the Anthropic SDK's tool runner. Credentials
 * come from the environment (ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN) or an
 * `ant auth login` profile; levi never stores them.
 */
export const anthropicBackend: Backend = {
  name: "anthropic-api",

  async unavailable() {
    if (process.env.ANTHROPIC_API_KEY || process.env.ANTHROPIC_AUTH_TOKEN) return null;
    const cfgDir = process.env.XDG_CONFIG_HOME ?? path.join(os.homedir(), ".config");
    if (existsSync(path.join(cfgDir, "anthropic"))) return null; // `ant auth login` profile
    return "no ANTHROPIC_API_KEY and no `ant auth login` profile";
  },

  async run(task) {
    const { cfg } = task.ctx;
    const a = cfg.backends.anthropic;
    const client = new Anthropic();

    const tools = toolsFor(task.role, { cfg: task.ctx.cfg }).map((t) =>
      betaZodTool({
        name: t.name,
        description: t.description,
        inputSchema: t.schema,
        run: async (input) => {
          const r = await callTool(task.ctx, t, input);
          // Throwing makes the runner send an is_error tool_result.
          if (r.isError) throw new Error(r.text);
          return r.text;
        },
      }),
    );

    try {
      const runner = client.beta.messages.toolRunner({
        model: a.model,
        max_tokens: 16000,
        max_iterations: a.maxIterations,
        thinking: { type: "adaptive" },
        output_config: { effort: a.effort },
        // Security work can trip safety classifiers; let the API retry on a fallback model.
        betas: ["server-side-fallback-2026-07-01"],
        fallbacks: "default",
        system: [{ type: "text", text: task.system, cache_control: { type: "ephemeral" } }],
        tools,
        messages: [{ role: "user", content: task.prompt }],
      });
      // Iterate instead of runUntilDone() so each assistant turn is logged as it arrives.
      let turns = 0;
      const total = { input: 0, cacheRead: 0, output: 0 };
      for await (const message of runner) {
        turns++;
        for (const b of message.content) {
          if (b.type === "text" && b.text) emit("agent.text", { text: b.text });
          else if (b.type === "thinking" && b.thinking) emit("agent.thinking", { text: b.thinking });
          else if (b.type === "tool_use") emit("agent.tool_use", { tool: b.name, input: b.input });
        }
        const u = message.usage;
        total.input += (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0);
        total.cacheRead += u.cache_read_input_tokens ?? 0;
        total.output += u.output_tokens ?? 0;
      }
      const final = await runner.done(); // throws when there was no message at all
      emit("agent.usage", {
        turns,
        model: final.model,
        input_tokens: total.input,
        cache_read_tokens: total.cacheRead,
        output_tokens: total.output,
        stop_reason: final.stop_reason,
      });
      if (final.stop_reason === "refusal") {
        const why = final.stop_details?.type === "refusal" ? final.stop_details.category : null;
        throw new Error(`the model declined this task (${why ?? "no category"})`);
      }
      const text = final.content
        .filter((b): b is Anthropic.Beta.Messages.BetaTextBlock => b.type === "text")
        .map((b) => b.text)
        .join("\n");
      if (final.stop_reason === "max_tokens") return { text: `${text}\n[output truncated at max_tokens]`, backend: "anthropic-api" };
      return { text, backend: "anthropic-api" };
    } catch (e) {
      if (e instanceof Anthropic.AuthenticationError) {
        throw new Error("Anthropic authentication failed: run `ant auth login` or set ANTHROPIC_API_KEY", { cause: e });
      }
      if (e instanceof Anthropic.RateLimitError) throw new Error("Anthropic rate limit hit; retry later or lower triage.verifiers", { cause: e });
      if (e instanceof Anthropic.APIError) throw new Error(`Anthropic API error ${e.status ?? ""}: ${e.message}`, { cause: e });
      throw e;
    }
  },
};
