import { Readable, Writable } from "node:stream";
import {
  client,
  type ClientContext,
  type InitializeResponse,
  type McpServer,
  methods,
  ndJsonStream,
  type NewSessionRequest,
  type NewSessionResponse,
  type PromptResponse,
  PROTOCOL_VERSION,
  RequestError,
  type RequestPermissionRequest,
  type RequestPermissionResponse,
} from "@agentclientprotocol/sdk";
import type { OpenProcess } from "../../util/exec.js";
import { log } from "../../util/log.js";
import { VERSION } from "../../util/version.js";
import type { McpCommand } from "../sandbox.js";
import { limitNotice } from "../usage-limit.js";
import { Turn, type TurnUsage } from "./events.js";

/**
 * Runs one task with an agent that speaks the Agent Client Protocol (v1) over standard input and
 * output. The protocol is only how levi talks to it: what the agent may do is decided by its own
 * settings, which each backend passes in, and by the sandbox.
 *
 * levi offers the agent no file system and no terminal, and turns down every permission request.
 * What an agent asks permission for is described by the agent itself, so it proves nothing; the
 * tools a role may use are allowed beforehand and never lead to a request.
 */
export interface AcpTask {
  /** For error messages, e.g. "claude". */
  name: string;
  proc: OpenProcess;
  /** The session's working directory. */
  cwd: string;
  /** levi's MCP server, unless the agent gets it another way. */
  mcp?: McpCommand;
  prompt: string;
  /** Called right before the prompt is sent: until then nothing has happened that cannot be tried another way. */
  onPrompt?: () => void;
  /** Continue this session, with a shorter prompt. Starts a new one when that fails. */
  resume?: { id: string; prompt: string };
  /** Extra settings for the session, in the agent's own terms. */
  meta?: Record<string, unknown>;
  /** The session mode to run in. Fails when the agent does not have it: a mode limits what it may do. */
  mode?: string;
  model?: string;
  /** The session's title in the agent's history. Without one, some agents ask a model for it. */
  title?: string;
  /** Delete the session afterwards, where the agent can: levi will not continue it, and it would fill the user's history. */
  discard?: boolean;
  /** Called with the session's id once the agent is gone, however the turn ended. */
  onGone?: (sessionId: string) => Promise<void>;
  timeoutMs: number;
  /** After a timeout, how long the agent gets to end its turn before it is stopped. */
  cancelMs?: number;
  /** Messages in the agent's own format. When set, they are logged in place of the ACP updates. */
  raw?: { method: string; on: (params: unknown) => void };
  /**
   * Wait for this before the prompt: some agents answer while levi's MCP server is still starting.
   * A notification from the agent, or a check to repeat when it sends none.
   */
  ready?: ({ method: string; when: (params: unknown) => boolean } | { poll: () => boolean }) & { timeoutMs?: number };
  /** Where the agent reports usage, when that is not in the usual place. */
  usage?: (result: PromptResponse) => TurnUsage | undefined;
}

export interface AcpResult {
  text: string;
  stopReason: string;
  sessionId: string;
  contextLeft?: number;
}

/** Starting an agent and its MCP servers. */
const SETUP_MS = 2 * 60_000;
const READY_MS = 60_000;
const POLL_MS = 50;
const CANCEL_MS = 10_000;
const DISCARD_MS = 5_000;
const AUTH_REQUIRED = -32000;

export function refusal(p: RequestPermissionRequest): RequestPermissionResponse {
  // Never reject_always: some agents store that as a rule in the user's own settings.
  const no = p.options.find((o) => o.kind === "reject_once");
  return { outcome: no ? { outcome: "selected", optionId: no.optionId } : { outcome: "cancelled" } };
}

/** An agent's error in words that the router's classifyFailure() understands. */
export function acpError(name: string, e: unknown): Error {
  if (!(e instanceof RequestError)) return e instanceof Error ? e : new Error(String(e));
  const data = (e.data && typeof e.data === "object" ? e.data : {}) as { errorKind?: unknown; details?: unknown; message?: unknown };
  const more = [data.details, data.message, e.data].find((x): x is string => typeof x === "string" && !e.message.includes(x));
  const text = [e.message, more].filter(Boolean).join(": ");
  const kind = e.code === AUTH_REQUIRED ? "not logged in: " : data.errorKind === "rate_limit" ? "rate limit: " : "";
  return new Error(`${name} failed: ${kind}${text}`, { cause: e });
}

const later = (ms: number) =>
  new Promise<void>((r) => {
    setTimeout(r, ms).unref();
  });

export async function runAcp(t: AcpTask): Promise<AcpResult> {
  const turn = new Turn({ log: !t.raw });
  const refused: string[] = [];
  let session: string | undefined;
  let listening = false;
  let discard = false;

  const app = client({ name: "levi" })
    .onNotification(methods.client.session.update, ({ params }) => {
      // Loading a session replays it first; a subagent's session is not the answer.
      if (listening && params.sessionId === session) turn.update(params.update);
    })
    .onRequest(methods.client.session.requestPermission, ({ params }) => {
      const what = params.toolCall.title ?? "a tool";
      refused.push(what);
      log.debug(`${t.name}: refused permission for ${what.slice(0, 200)}`);
      return refusal(params);
    });
  if (t.raw) {
    const { method, on } = t.raw;
    app.onNotification(
      method,
      (p: unknown) => p,
      ({ params }) => on(params),
    );
  }
  let polling: NodeJS.Timeout | undefined;
  let isReady = () => {};
  const ready = new Promise<void>((r) => (isReady = r));
  if (t.ready && "method" in t.ready) {
    const { method, when } = t.ready;
    app.onNotification(
      method,
      (p: unknown) => p,
      ({ params }) => {
        if (when(params)) isReady();
      },
    );
  }

  const conn = app.connect(ndJsonStream(Writable.toWeb(t.proc.stdin) as WritableStream<Uint8Array>, Readable.toWeb(t.proc.stdout) as ReadableStream<Uint8Array>));
  const agent = conn.agent;
  try {
    const { id, resumed } = await within(
      SETUP_MS,
      `${t.name} timed out while starting`,
      setup(agent, t, (s, canDelete) => {
        session = s;
        discard = !!t.discard && canDelete;
      }),
    );
    if (t.ready) {
      const { ready: r } = t;
      if ("poll" in r) polling = setInterval(() => r.poll() && isReady(), POLL_MS);
      await within(r.timeoutMs ?? READY_MS, `${t.name} is not available: it did not start levi's tools`, ready).finally(() => clearInterval(polling));
    }
    listening = true;
    t.onPrompt?.();
    const answer = agent.request(methods.agent.session.prompt, { sessionId: id, prompt: [{ type: "text", text: resumed ? t.resume!.prompt : t.prompt }] });
    const r = await within(t.timeoutMs, `${t.name} timed out`, answer, async () => {
      // Ask it to stop first, so that it can save its session and end its own programs.
      await agent.notify(methods.agent.session.cancel, { sessionId: id }).catch(() => {});
      await Promise.race([answer.catch(() => {}), later(t.cancelMs ?? CANCEL_MS)]);
    });
    turn.end({ stopReason: r.stopReason, usage: t.usage ? t.usage(r) : (r as { usage?: TurnUsage | null }).usage, refused, resumed });
    const text = turn.text;
    const notice = limitNotice(text);
    if (notice) throw new Error(notice);
    if (!text && r.stopReason !== "end_turn") throw new Error(`${t.name} stopped without an answer: ${r.stopReason}`);
    return { text, stopReason: r.stopReason, sessionId: id, contextLeft: turn.contextLeft };
  } catch (e) {
    if (e instanceof RequestError) throw acpError(t.name, e);
    // A lost connection says little; how the program ended says more.
    const end = await Promise.race([t.proc.exited, later(500)]);
    if (end && !(e instanceof TimeoutError)) throw new Error(`${t.name} ended early (exit ${end.exitCode}): ${t.proc.stderrTail().trim().slice(-800) || (e as Error).message}`, { cause: e });
    throw e;
  } finally {
    if (discard)
      await Promise.race([
        agent.request(methods.agent.session.delete, { sessionId: session! }).catch((e: unknown) => log.debug(`${t.name}: session not deleted: ${(e as Error).message}`)),
        later(DISCARD_MS),
      ]);
    conn.close();
    await t.proc.stop();
    if (session) await t.onGone?.(session);
  }
}

async function setup(agent: ClientContext, t: AcpTask, started: (id: string, canDelete: boolean) => void): Promise<{ id: string; resumed: boolean }> {
  const init = await agent.request(methods.agent.initialize, {
    protocolVersion: PROTOCOL_VERSION,
    clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false },
    clientInfo: { name: "levi", version: VERSION },
  });
  if (init.protocolVersion !== PROTOCOL_VERSION) throw new Error(`${t.name} is not available: it speaks ACP version ${init.protocolVersion}, levi speaks ${PROTOCOL_VERSION}`);
  const mcpServers: McpServer[] = t.mcp ? [{ name: "levi", command: t.mcp.command, args: t.mcp.args, env: [] }] : [];
  const base: NewSessionRequest = { cwd: t.cwd, mcpServers, ...(t.meta ? { _meta: t.meta } : {}) };

  let id = t.resume?.id;
  const old = id ? await resume(agent, init, { ...base, sessionId: id }) : undefined;
  let s = old;
  if (!s) {
    const fresh: NewSessionResponse = await agent.request(methods.agent.session.new, base);
    id = fresh.sessionId;
    s = fresh;
  }
  started(id!, !!init.agentCapabilities?.sessionCapabilities?.delete);

  if (t.mode) await setMode(agent, t.name, id!, s, t.mode);
  if (t.model) {
    const option = s.configOptions?.find((o) => o.category === "model");
    if (!option) throw new Error(`${t.name} does not let levi choose a model (asked for ${t.model})`);
    await agent.request(methods.agent.session.setConfigOption, { sessionId: id!, configId: option.id, value: t.model });
  }
  if (t.title && !old && init.agentCapabilities?.sessionCapabilities?.title) await agent.request(methods.agent.session.setTitle, { sessionId: id!, title: t.title });
  return { id: id!, resumed: !!old };
}

/** Agents offer their modes as such, or as a config option of the category "mode" (opencode). */
async function setMode(agent: ClientContext, name: string, sessionId: string, s: Pick<NewSessionResponse, "modes" | "configOptions">, mode: string): Promise<void> {
  const fail = (why: string) => new Error(`${name} is not available: it ${why} "${mode}" mode, which levi needs to limit it`);
  if (s.modes?.availableModes.some((m) => m.id === mode)) {
    if (s.modes.currentModeId !== mode) await agent.request(methods.agent.session.setMode, { sessionId, modeId: mode });
    return;
  }
  const option = s.configOptions?.find((o) => o.category === "mode" && o.type === "select" && o.options.some((x) => ("options" in x ? x.options : [x]).some((v) => v.value === mode)));
  if (!option) throw fail("has no");
  const r = await agent.request(methods.agent.session.setConfigOption, { sessionId, configId: option.id, value: mode });
  if (r.configOptions.find((o) => o.id === option.id)?.currentValue !== mode) throw fail("did not switch to the");
}

/** undefined when the session cannot be continued (deleted, expired, or the agent cannot do it). */
async function resume(
  agent: ClientContext,
  init: InitializeResponse,
  req: { cwd: string; mcpServers: McpServer[]; sessionId: string },
): Promise<Pick<NewSessionResponse, "modes" | "configOptions"> | undefined> {
  const can = init.agentCapabilities;
  try {
    if (can?.sessionCapabilities?.resume) return await agent.request(methods.agent.session.resume, req);
    if (can?.loadSession) return await agent.request(methods.agent.session.load, req);
  } catch (e) {
    if (!(e instanceof RequestError) || e.code === AUTH_REQUIRED) throw e;
    log.debug(`cannot continue the session: ${e.message}`);
  }
  return undefined;
}

class TimeoutError extends Error {}

/** `p`, or a TimeoutError after `ms`, once `giveUp` is done. */
async function within<T>(ms: number, message: string, p: Promise<T>, giveUp?: () => Promise<void>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<"late">((r) => {
    timer = setTimeout(() => r("late"), ms);
  });
  try {
    const first = await Promise.race([p.then((v) => ({ v })), late]);
    if (first !== "late") return first.v;
    p.catch(() => {}); // its answer no longer matters
    await giveUp?.();
    throw new TimeoutError(message);
  } finally {
    clearTimeout(timer);
  }
}
