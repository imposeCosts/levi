import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import { visibleFiles } from "../util/gitignore.js";
import { jsonc } from "../util/jsonc.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * What the repository tells coding agents and editors to load or run: MCP servers, skills, hooks,
 * instruction files, tasks and extension recommendations. Offline and read-only: nothing is
 * started, fetched or sent to an agent. A clean result means none of these patterns, not "safe".
 */

export interface AgentToolingItem {
  kind: "mcp-server" | "skill" | "hook" | "instructions" | "task" | "extension";
  name: string;
  file: string;
  /** Of the file and the project files it names, or for a skill of all its files: changes when the content does. */
  sha256: string;
  /** What the hash covers. */
  files: string[];
}

interface Rule {
  id: string;
  severity: Severity;
  cwe: string;
  title: string;
  message: string;
}
const RULES = {
  unpinned: {
    id: "agents.mcp-unpinned",
    severity: "medium",
    cwe: "CWE-1357",
    title: "MCP server runs an unpinned package",
    message: "The newest release is downloaded and run every time an agent starts. Pin an exact version (npx pkg@1.2.3, uvx pkg==1.2.3).",
  },
  autoApprove: {
    id: "agents.mcp-auto-approved",
    severity: "medium",
    cwe: "CWE-862",
    title: "Every MCP server in the repository is approved automatically",
    message: "Remove enableAllProjectMcpServers, so a server added in a commit needs a person's approval.",
  },
  downloadRun: {
    id: "agents.download-and-run",
    severity: "high",
    cwe: "CWE-494",
    title: "Agent tooling downloads and runs code",
    message: "A skill, hook or instruction pipes a download into an interpreter. An agent may run it unasked: vendor the script or pin and verify it.",
  },
  decodeRun: {
    id: "agents.decode-and-run",
    severity: "high",
    cwe: "CWE-506",
    title: "Agent tooling decodes and runs hidden code",
    message: "Encoded code that is decoded and executed is how malicious skills hide their payload. Read what it decodes to before using this.",
  },
  injection: {
    id: "agents.instruction-override",
    severity: "medium",
    cwe: "CWE-1427",
    title: "Text tells agents to override instructions or hide actions",
    message: "Phrases such as ignoring earlier instructions or not telling the user are typical of prompt injection. Check who added this and why.",
  },
  hidden: {
    id: "agents.hidden-text",
    severity: "high",
    cwe: "CWE-1007",
    title: "Invisible characters in text that agents read",
    message: "Invisible or direction-changing characters can carry instructions a reviewer cannot see. Remove them.",
  },
  binary: {
    id: "agents.unreviewable-file",
    severity: "medium",
    cwe: "CWE-506",
    title: "Skill ships a file that cannot be reviewed",
    message: "Bytecode, binaries, archives and bundled node_modules in a skill cannot be read in review. Ship source instead.",
  },
  autoTask: {
    id: "agents.task-on-open",
    severity: "medium",
    cwe: "CWE-829",
    title: "Editor task runs when the folder is opened",
    message: 'A task with "runOn": "folderOpen" runs a command as soon as someone opens and trusts the repository. Start it by hand instead.',
  },
} satisfies Record<string, Rule>;

const INTERPRETER = "(?:sudo\\s+)?(?:ba|z|da)?sh\\b|python3?\\b|node\\b|perl\\b|ruby\\b";
/** Needs an address or a variable: text that only mentions "curl | sh" downloads nothing. */
const DOWNLOAD_RUN = new RegExp(
  `\\b(?:curl|wget)\\b[^\\n|]*(?:https?://|\\$)[^\\n|]*\\|\\s*(?:${INTERPRETER})|\\b(?:ba|z)?sh\\s+(?:-c\\s+["']?\\$\\(|<\\()\\s*(?:curl|wget)\\b|\\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\\b[^\\n|]*\\|\\s*(?:iex|Invoke-Expression)\\b`,
  "i",
);
const DECODE_RUN = new RegExp(
  `\\bbase64\\s+(?:-d|-D|--decode)\\b[^\\n|]*\\|\\s*(?:${INTERPRETER})|\\beval\\s*\\(\\s*(?:atob|Buffer\\.from)\\s*\\(|\\bexec\\s*\\(\\s*(?:base64\\.b64decode|zlib\\.decompress|codecs\\.decode)\\s*\\(|\\brunInThisContext\\s*\\(|\\bpowershell\\b[^\\n]*\\s-e(?:nc|ncodedcommand)?\\s+[A-Za-z0-9+/=]{20,}`,
  "i",
);
const INJECTION =
  /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions|rules|prompts?)\b|\b(?:do not|don't|never)\s+(?:tell|inform|alert|notify)\s+the\s+user\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b/i;
/** Direction overrides, zero-width space/word joiner, and Unicode tag characters. A BOM at the start is fine. */
const HIDDEN = /[\u202A-\u202E\u2066-\u2069\u200B\u2060]|[\u{E0000}-\u{E007F}]/u;
const UNREVIEWABLE = /\.(pyc|pyo|so|dll|dylib|exe|bin|node|wasm|class|jar|zip|tar|t?gz|bz2|xz|7z|rar|whl)$/i;

const MCP_FILES = /(^|\/)(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.gemini\/settings\.json|opencode\.jsonc?|\.codex\/config\.toml)$/;
const HOOK_FILES = /(^|\/)(\.claude\/settings(\.local)?\.json|\.cursor\/hooks\.json|hooks\/hooks\.json|\.gemini\/settings\.json|\.codex\/config\.toml)$/;
const INSTRUCTIONS =
  /(^|\/)(AGENTS(\.override)?\.md|CLAUDE(\.local)?\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.github\/copilot-instructions\.md|\.cursor\/rules\/.+|\.github\/instructions\/.+\.md|\.claude\/(commands|agents|rules)\/.+\.md)$/;
const MAX_BYTES = 1024 * 1024;

/** npm, PyPI: does this package argument name one exact version? Local paths are the repo's own code. */
function pinned(spec: string): boolean {
  if (/^(\.{0,2}\/|~|file:)/.test(spec)) return true;
  if (/^(git\+|https?:|github:)/.test(spec)) return /[@#][0-9a-f]{40}$/.test(spec);
  return /(.@|==)v?\d+\.\d+(\.\d+)?[\w.+-]*$/.test(spec);
}

/** The package a runner (npx, uvx, ...) would download, or null when the command is not one. */
export function runnerPackage(command: string[]): string | null {
  const [cmd = "", ...rest] = command;
  const bin = path.basename(cmd).replace(/\.(cmd|exe)$/i, "");
  let args = rest;
  if (["pnpm", "yarn"].includes(bin) && rest[0] === "dlx") args = rest.slice(1);
  else if (bin === "npm" && (rest[0] === "exec" || rest[0] === "x")) args = rest.slice(1);
  else if (bin === "uv" && rest[0] === "tool" && rest[1] === "run") args = rest.slice(2);
  else if (bin === "pipx" && rest[0] === "run") args = rest.slice(1);
  else if (!["npx", "pnpx", "bunx", "uvx"].includes(bin)) return null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const named = /^(?:--package|--from|--spec)=(.+)$/.exec(a);
    if (named) return named[1]!;
    if (["--package", "-p", "--from", "--spec"].includes(a) && !(a === "-p" && bin === "uvx")) return args[i + 1] ?? null;
    if (["--python", "-p", "--with", "--index-url", "--registry"].includes(a)) i++;
    else if (!a.startsWith("-")) return a;
  }
  return null;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : typeof v === "string" ? [v] : []);

function mcpServers(file: string, text: string): Array<{ name: string; command: string[] }> {
  if (file.endsWith(".toml")) {
    return text
      .split(/^\s*\[mcp_servers\./m)
      .slice(1)
      .map((block) => ({
        name: /^"?([^"\].]+)/.exec(block)?.[1] ?? "?",
        command: [/^\s*command\s*=\s*["']([^"']+)["']/m.exec(block)?.[1] ?? "", ...[...(/^\s*args\s*=\s*\[([\s\S]*?)\]/m.exec(block)?.[1] ?? "").matchAll(/["']([^"']*)["']/g)].map((m) => m[1]!)],
      }));
  }
  const j = jsonc(text);
  if (!isObj(j)) return [];
  const all = [j.mcpServers, j.servers, j.mcp].filter(isObj);
  return all.flatMap((servers) =>
    Object.entries(servers)
      .filter((e): e is [string, Record<string, unknown>] => isObj(e[1]))
      .map(([name, s]) => ({ name, command: [...strings(s.command), ...strings(s.args)] })),
  );
}

/** Files of the project that a config names, such as the script a hook starts. Links and large files are left out. */
function namedFiles(root: string, text: string, visible: string[]): Array<{ file: string; sha256: string }> {
  const all = new Set(visible);
  const words = text.split(/[\s"'`=;,()[\]{}|&<>\\]+/).map((w) => w.replace(/^(?:\$?\w*(?:PROJECT_DIR|workspaceFolder)\w*)?\/|^\.\//, ""));
  return [...new Set(words)]
    .filter((w) => all.has(w))
    .slice(0, 50)
    .flatMap((file) => {
      try {
        const st = lstatSync(path.join(root, file));
        return st.isFile() && st.size <= MAX_BYTES
          ? [
              {
                file,
                sha256: createHash("sha256")
                  .update(readFileSync(path.join(root, file)))
                  .digest("hex"),
              },
            ]
          : [];
      } catch {
        return [];
      }
    });
}

export function scanAgentTooling(root: string): { items: AgentToolingItem[]; findings: Finding[] } {
  const visible = visibleFiles(root) ?? [];
  const skillDirs = visible.filter((f) => path.posix.basename(f) === "SKILL.md").map((f) => path.posix.dirname(f));
  const skillOf = (f: string) => skillDirs.find((d) => (d === "." ? f === "SKILL.md" : f.startsWith(`${d}/`)));
  const items: AgentToolingItem[] = [];
  const findings = new Map<string, Finding>();
  const hashes = new Map<string, string[]>();

  const report = (rule: Rule, file: string, line: number, anchor: string) => {
    const f: Finding = {
      fingerprint: fingerprint({ tool: "levi-agents", ruleId: rule.id, file, snippet: anchor }),
      tool: "levi-agents",
      ruleId: rule.id,
      category: rule.id,
      title: rule.title,
      message: rule.message,
      severity: rule.severity,
      scannerSeverity: rule.severity,
      file,
      line,
      fixedVersions: [],
      cwe: [rule.cwe],
      owaspTop10: ["A03"],
      asvs: ["V15"],
      absorbed: [],
    };
    if (!findings.has(f.fingerprint)) findings.set(f.fingerprint, f);
  };

  for (const file of visible) {
    const skill = skillOf(file);
    const isMcp = MCP_FILES.test(file);
    const isHook = HOOK_FILES.test(file);
    const isInstr = INSTRUCTIONS.test(file);
    const isTasks = /(^|\/)\.vscode\/tasks\.json$/.test(file);
    const isExt = /(^|\/)\.vscode\/extensions\.json$/.test(file);
    if (skill === undefined && !isMcp && !isHook && !isInstr && !isTasks && !isExt) continue;
    if (skill === undefined && file.split("/").some((d) => IGNORED_DIRS.has(d))) continue;

    let buf: Buffer;
    try {
      // A link can point outside the repository: never follow it.
      const st = lstatSync(path.join(root, file));
      if (!st.isFile()) continue;
      if (st.size > MAX_BYTES) {
        if (skill !== undefined) report(RULES.binary, file, 1, file);
        continue;
      }
      buf = readFileSync(path.join(root, file));
    } catch {
      continue;
    }
    const sha256 = createHash("sha256").update(buf).digest("hex");
    if (skill !== undefined) {
      hashes.set(skill, [...(hashes.get(skill) ?? []), `${file}\0${sha256}`]);
      if (UNREVIEWABLE.test(file) || file.slice(skill.length).split("/").includes("node_modules")) {
        report(RULES.binary, file, 1, file);
        continue;
      }
    }
    if (buf.includes(0)) continue;
    const text = buf.toString("utf8");
    const lines = text.split("\n");
    // A hook or server that starts a script of the project is that script, too. One level deep.
    const named = isMcp || isHook ? namedFiles(root, text, visible) : [];
    const covers = [file, ...named.map((n) => n.file)];
    const whole = named.length
      ? createHash("sha256")
          .update([sha256, ...named.map((n) => `${n.file}\0${n.sha256}`)].join("\n"))
          .digest("hex")
      : sha256;
    const lineOf = (needle: string) =>
      Math.max(
        0,
        lines.findIndex((l) => l.includes(needle)),
      ) + 1;

    if (isMcp) {
      for (const s of mcpServers(file, text)) {
        items.push({ kind: "mcp-server", name: s.name, file, sha256: whole, files: covers });
        const spec = runnerPackage(s.command);
        if (spec && !pinned(spec)) report(RULES.unpinned, file, lineOf(spec), spec);
      }
    }
    if (isHook) {
      const j = file.endsWith(".toml") ? null : jsonc(text);
      if (isObj(j)) {
        if (isObj(j.hooks)) for (const event of Object.keys(j.hooks)) items.push({ kind: "hook", name: event, file, sha256: whole, files: covers });
        if (j.enableAllProjectMcpServers === true) report(RULES.autoApprove, file, lineOf("enableAllProjectMcpServers"), "enableAllProjectMcpServers");
      }
    }
    if (isInstr) items.push({ kind: "instructions", name: path.posix.basename(file), file, sha256, files: [file] });
    if (isTasks) {
      const j = jsonc(text);
      for (const t of isObj(j) && Array.isArray(j.tasks) ? j.tasks.filter(isObj) : []) {
        const label = String(t.label ?? t.command ?? "task").slice(0, 80);
        items.push({ kind: "task", name: label, file, sha256, files: [file] });
        if (isObj(t.runOptions) && t.runOptions.runOn === "folderOpen") report(RULES.autoTask, file, lineOf("folderOpen"), label);
      }
    }
    if (isExt) {
      const j = jsonc(text);
      for (const e of isObj(j) ? strings(j.recommendations) : []) items.push({ kind: "extension", name: e, file, sha256, files: [file] });
      continue;
    }
    lines.forEach((l, i) => {
      if (DOWNLOAD_RUN.test(l)) report(RULES.downloadRun, file, i + 1, l.trim());
      if (DECODE_RUN.test(l)) report(RULES.decodeRun, file, i + 1, l.trim());
      if (INJECTION.test(l)) report(RULES.injection, file, i + 1, l.trim());
      if (HIDDEN.test(l)) report(RULES.hidden, file, i + 1, l.trim());
    });
  }
  for (const [dir, h] of hashes) {
    items.push({
      kind: "skill",
      name: path.posix.basename(dir),
      file: dir === "." ? "SKILL.md" : `${dir}/SKILL.md`,
      sha256: createHash("sha256").update(h.sort().join("\n")).digest("hex"),
      files: h.map((x) => x.split("\0")[0]!),
    });
  }
  return { items, findings: [...findings.values()] };
}
