import type { SessionUpdate } from "@agentclientprotocol/sdk";
import { emit } from "../../util/events.js";

type ToolUpdate = Extract<SessionUpdate, { sessionUpdate: "tool_call" | "tool_call_update" }>;

/** Token counts of a turn. Not in stable ACP v1 yet: read when an agent sends them. */
export interface TurnUsage {
  inputTokens?: number;
  outputTokens?: number;
  cachedReadTokens?: number;
  cachedWriteTokens?: number;
  thoughtTokens?: number;
  turns?: number;
  costUsd?: number;
}

const hasInput = (v: unknown): v is object => !!v && typeof v === "object" && Object.keys(v).length > 0;
/** opencode first says only where a command runs, and what it is in the next update. */
const whole = (v: unknown) => hasInput(v) && Object.keys(v).some((k) => k !== "cwd" && k !== "workdir");

/** ACP `session/update` notifications → levi's `agent.*` events, and the agent's answer. */
export class Turn {
  /** What the agent wrote, split where it used a tool. */
  private readonly parts: string[] = [""];
  private thinking = "";
  private readonly tools = new Map<string, { name: string; input?: unknown; logged: boolean }>();
  private message?: string | null;
  private cost?: number;
  private context?: { used: number; size: number };
  private readonly log: boolean;

  /** log: false when the agent's own messages are logged instead. */
  constructor(o: { log: boolean }) {
    this.log = o.log;
  }

  update(u: SessionUpdate): void {
    switch (u.sessionUpdate) {
      case "agent_message_chunk":
        this.endThinking();
        // A new message: Codex, for one, puts its own warnings before the answer.
        if (u.messageId !== this.message) this.endText();
        this.message = u.messageId;
        if (u.content.type === "text") this.parts[this.parts.length - 1] += u.content.text;
        break;
      case "agent_thought_chunk":
        if (u.content.type === "text") this.thinking += u.content.text;
        break;
      case "tool_call":
      case "tool_call_update":
        this.tool(u);
        break;
      case "usage_update":
        this.context = { used: u.used, size: u.size };
        if (u.cost?.currency === "USD") this.cost = u.cost.amount;
        break;
    }
  }

  /** Text arrives in pieces: it is logged once it is complete. */
  private endText(): void {
    const text = this.parts.at(-1)!.trim();
    if (!text) return;
    if (this.log) emit("agent.text", { text });
    this.parts.push("");
  }

  private endThinking(): void {
    if (this.thinking.trim() && this.log) emit("agent.thinking", { text: this.thinking });
    this.thinking = "";
  }

  private tool(u: ToolUpdate): void {
    const known = this.tools.get(u.toolCallId);
    if (!known) {
      this.endThinking();
      this.endText();
    }
    const t = known ?? { name: "tool", logged: false };
    if (u.title) t.name = u.title;
    if (hasInput(u.rawInput)) t.input = { ...(t.input as object | undefined), ...u.rawInput };
    this.tools.set(u.toolCallId, t);
    // The input often follows in a later update.
    if (whole(t.input) || u.status === "completed" || u.status === "failed") this.logTool(t);
  }

  private logTool(t: { name: string; input?: unknown; logged: boolean }): void {
    if (t.logged) return;
    t.logged = true;
    if (this.log) emit("agent.tool_use", { tool: t.name, input: t.input });
  }

  /** Call when the turn is over. `refused`: permission requests levi turned down. */
  end(o: { stopReason: string; usage?: TurnUsage | null; refused: string[]; resumed: boolean }): void {
    this.endThinking();
    this.endText();
    for (const t of this.tools.values()) this.logTool(t);
    if (!this.log) return;
    const u = o.usage;
    // The cost is a total of the session: after a resume it holds what earlier runs already counted.
    // Free models and those without a known price report 0, which is not a price either.
    const cost = u?.costUsd ?? (o.resumed ? undefined : this.cost || undefined);
    // Nothing reported: say nothing, so the summary shows "usage not reported" rather than zeros.
    if (!u && cost === undefined) return;
    emit("agent.usage", {
      ...(u?.turns !== undefined ? { turns: u.turns } : {}),
      ...(u
        ? {
            input_tokens: (u.inputTokens ?? 0) + (u.cachedWriteTokens ?? 0),
            cache_read_tokens: u.cachedReadTokens ?? 0,
            output_tokens: (u.outputTokens ?? 0) + (u.thoughtTokens ?? 0),
          }
        : {}),
      ...(cost !== undefined ? { cost_usd: cost } : {}),
      stop_reason: o.stopReason,
      ...(o.refused.length ? { permission_denials: o.refused } : {}),
    });
  }

  /** The answer: the last thing it wrote. What came before a tool call was thinking aloud. */
  get text(): string {
    return this.parts.findLast((p) => p.trim())?.trim() ?? "";
  }

  /** Percent of the context window still free, when the agent says. */
  get contextLeft(): number | undefined {
    const c = this.context;
    return c && c.size > 0 && c.used > 0 ? Math.max(0, Math.floor((1 - c.used / c.size) * 100)) : undefined;
  }
}
