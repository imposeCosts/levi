import { input, select } from "@inquirer/prompts";
import { getBackend } from "../agents/backend.js";
import { BackendName, type Config } from "../config/schema.js";
import { saveUserSettings, userConfigFile } from "../config/user.js";
import { bold, log } from "../util/log.js";

const MODEL_KEY = {
  "claude-code": "claudeCode",
  "anthropic-api": "anthropic",
  codex: "codex",
  opencode: "opencode",
  cursor: "cursor",
  grok: "grok",
  antigravity: "antigravity",
  ollama: "ollama",
} as const;

/** Asks for the preferred agent and its models, and saves them to the user config. */
export async function setupAgent(cfg: Config, preferred?: BackendName): Promise<void> {
  log.info(bold("\nAgent and model (saved for you, not committed to the repo):\n"));
  const status = await Promise.all(BackendName.options.map(async (name) => ({ name, why: await (await getBackend(name)).unavailable(cfg) })));
  const usable = status.find((s) => !s.why)?.name;
  const current = cfg.agents.deep?.[0] ?? cfg.backends.order[0];
  const agent = await select<BackendName>({
    message: "Which agent should levi use first?",
    default: preferred ?? (status.some((s) => s.name === current && !s.why) ? current : usable),
    choices: status.map((s) => ({ value: s.name, name: s.why ? `${s.name} (not available: ${s.why.split("\n")[0]})` : s.name })),
  });

  const first = (order: BackendName[]) => [agent, ...order.filter((b) => b !== agent)];
  const settings: Array<[string[], unknown]> = [[["backends", "order"], first(cfg.backends.order)]];
  if (cfg.agents.deep) settings.push([["agents", "deep"], first(cfg.agents.deep)]);

  const key = MODEL_KEY[agent];
  const models = cfg.backends[key] as { model?: string; lightModel?: string };
  const ask = async (field: "model" | "lightModel", message: string) => {
    const value = (await input({ message, default: models[field] ?? "" })).trim();
    // Blank removes the setting, so the agent's own default applies.
    settings.push([["backends", key, field], value || undefined]);
  };
  await ask("model", `${agent} model (blank = its default)`);
  if (agent !== "ollama") await ask("lightModel", `${agent} model for light tasks: verify, dependency review, tests (blank = default)`);

  saveUserSettings(settings);
  log.ok(`saved to ${userConfigFile()}`);
}
