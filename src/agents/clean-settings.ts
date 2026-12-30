import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * An agent program's settings also hold the keys of the user's MCP servers. levi does not connect
 * those, so an agent with a shell gets the settings without them. Earlier versions of a settings
 * file (.bak) hold the same keys and are left out.
 */
type Json = Record<string, unknown>;

/** JSON with comments and trailing commas, as opencode allows it. */
export function parseJsonc(text: string): Json {
  const plain = text.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_, s?: string) => s ?? "").replace(/("(?:\\.|[^"\\])*")|,(?=\s*[}\]])/g, (_, s?: string) => s ?? "");
  const v = JSON.parse(plain || "{}") as unknown;
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an object");
  return v as Json;
}
const without =
  (...keys: string[]) =>
  (text: string) =>
    JSON.stringify(Object.fromEntries(Object.entries(parseJsonc(text)).filter(([k]) => !keys.includes(k))));

/** Codex's config.toml without any table or key for MCP servers. */
export function tomlWithoutMcp(text: string): string {
  let skip = false;
  return text
    .split("\n")
    .filter((line) => {
      if (/^\s*\[\[?[^[\]]+\]\]?\s*(#.*)?$/.test(line)) skip = line.includes("mcp_servers");
      return !skip && !/^\s*"?mcp_servers/.test(line);
    })
    .join("\n");
}

const absolute = (p: string | undefined) => (p && path.isAbsolute(p) ? p : undefined);
/** Per program: the directory with its settings, and what to do with the files in it. */
function files(login: string): Array<{ file: string; clean: (text: string) => string }> {
  const home = os.homedir();
  if (login === "claude") {
    const own = absolute(process.env.CLAUDE_CONFIG_DIR);
    // "projects" holds MCP servers too, and names every project.
    return [{ file: path.join(own ?? home, ".claude.json"), clean: without("mcpServers", "projects") }];
  }
  if (login === "codex") return [{ file: path.join(absolute(process.env.CODEX_HOME) ?? path.join(home, ".codex"), "config.toml"), clean: tomlWithoutMcp }];
  if (login === "cursor-agent") return [{ file: path.join(home, ".cursor", "mcp.json"), clean: () => '{"mcpServers":{}}' }];
  if (login === "opencode") {
    const dir = path.join(absolute(process.env.XDG_CONFIG_HOME) ?? path.join(home, ".config"), "opencode");
    return ["config.json", "opencode.json", "opencode.jsonc"].map((f) => ({ file: path.join(dir, f), clean: without("mcp") }));
  }
  return [];
}

/** Cleaned copies in `dir`, as [copy, shown as]. Fails when a file cannot be cleaned: better no agent than a leak. */
export function cleanSettings(login: string, dir: string): Array<[string, string]> {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const out: Array<[string, string]> = [];
  const add = (shown: string, text: string) => {
    const copy = path.join(dir, String(out.length));
    writeFileSync(copy, text, { mode: 0o600 });
    out.push([copy, shown]);
  };
  const list = files(login);
  for (const { file, clean } of list) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    try {
      add(file, clean(text));
    } catch (e) {
      throw new Error(`${login} is not available: levi cannot take the keys of your MCP servers out of ${file} (${(e as Error).message}); agents.lockdown: true does without`, { cause: e });
    }
  }
  const dirs = new Set(list.map((x) => path.dirname(x.file)).filter((d) => d !== os.homedir()));
  if (login === "claude") dirs.add(path.join(os.homedir(), ".claude"));
  for (const d of dirs) {
    let names: string[] = [];
    try {
      names = readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isFile() && /\.bak\b|\.backup\b|~$/.test(e.name) ? [e.name] : []));
    } catch {
      /* no such directory */
    }
    for (const n of names) add(path.join(d, n), "");
  }
  return out;
}
