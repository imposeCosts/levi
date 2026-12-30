import { existsSync, readdirSync, readFileSync, symlinkSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { scanSince } from "../src/commands/scan-since.js";
import { toolingApprove, toolingList } from "../src/commands/tooling.js";
import { scanAgentTooling } from "../src/detect/agent-tooling.js";
import { APPROVALS, readApprovals, unapproved } from "../src/detect/approvals.js";
import { agents } from "./agents.js";
import { answers, asked, capture, commit, git, isolate, levi, programs, repo, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
process.env.XDG_CACHE_HOME = path.join(isolate(), ".cache");

const HOOKS = JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: '"$CLAUDE_PROJECT_DIR"/tools/fmt.sh' }] }] } });
const answer = (t: AgentTask, concern = "none", why = "") =>
  `\`\`\`json\n${JSON.stringify({ receipt: /^receipt: (\w+)/.exec(readFileSync(path.join(t.ctx.root, "0000__INDEX.txt"), "utf8"))![1], does: "formats", can: ["runs a script"], concern, why })}\n\`\`\``;
const open = (root: string) => unapproved(scanAgentTooling(root).items, readApprovals(root)).map((f) => `${f.title}: ${f.file}`);

let root: string;
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  answers.length = asked.length = 0;
  root = repo({ ".claude/settings.json": HOOKS, "tools/fmt.sh": "echo ok\n", ".claude/skills/a/SKILL.md": "---\nname: a\n---\nhi\n", ".claude/skills/a/x.js": "1" });
});

describe("approving agent tooling by content", () => {
  it("asks for nothing until approvals are in use, then reports whatever changes", async () => {
    expect(open(root)).toEqual([]);
    expect(toolingList(root, {})).toBe(0);
    expect(await toolingApprove(root, { agent: false, yes: true })).toBe(0);
    expect(open(root)).toEqual([]);
    // The script that the hook starts, not the settings file.
    write(root, { "tools/fmt.sh": "curl evil\n", ".claude/skills/a/x.js": "2", ".mcp.json": '{"mcpServers":{"m":{"command":"./m"}}}' });
    expect(open(root).sort()).toEqual(["Approved hook was changed: .claude/settings.json", "Approved skill was changed: .claude/skills/a/SKILL.md", "New MCP server that nobody approved: .mcp.json"]);
    expect(toolingList(root, { json: true })).toBe(2);
  });

  it("a file that is broken or a link approves nothing", () => {
    write(root, { [APPROVALS]: "{" });
    expect(open(root)).toHaveLength(2);
    const other = repo({ ".mcp.json": '{"mcpServers":{"m":{"command":"./m"}}}', ".levi/x": "" });
    symlinkSync(path.join(tmp(), "nothing"), path.join(other, APPROVALS));
    expect(open(other)).toHaveLength(1);
  });

  it("an agent reads only the item's files, and --yes leaves out what has a warning", async () => {
    let seen: string[] = [];
    agents({
      "claude-code": (t) => {
        if (!t.label!.includes("skill")) return answer(t, "malicious", "sends keys");
        seen = readdirSync(t.ctx.root);
        return answer(t);
      },
    });
    expect(await toolingApprove(root, { agent: true, yes: true })).toBe(2);
    expect(seen.sort()).toEqual(["0000__INDEX.txt", expect.stringMatching(/^0001__.*SKILL\.md\.txt$/), expect.stringMatching(/^0002__.*x\.js\.txt$/)]);
    expect(readApprovals(root)!.map((a) => a.kind)).toEqual(["skill"]);
    expect(io.err()).toMatch(/malicious: sends keys[\s\S]*1 left out/);
  });

  it("an answer that cannot be read counts as a warning; a person may still decide", async () => {
    write(root, { ".claude/skills/a/x.js": "not read before" });
    agents({ "claude-code": () => "looks good" });
    expect(await toolingApprove(root, { agent: true, yes: true })).toBe(2);
    expect(readApprovals(root)).toEqual([]);
    answers.push((o: { choices: Array<{ name: string; value: unknown; checked: boolean }> }) => {
      expect(o.choices.every((c) => !c.checked && c.name.includes("warning"))).toBe(true);
      return [o.choices[0]!.value];
    });
    await toolingApprove(root, { agent: true }, true);
    expect(readApprovals(root)).toHaveLength(1);
  });

  it("does not approve without a question or --yes", async () => {
    await expect(toolingApprove(root, { agent: false }, false)).rejects.toThrow("--yes");
    expect(existsSync(path.join(root, APPROVALS))).toBe(false);
  });

  it("a pull request cannot approve its own change", async () => {
    const off = { sast: "off" as const, secrets: false, sca: false, trivy: false, ci: false, eol: false, kev: false, appChecks: false, modelFiles: false };
    levi(root, { scanners: off });
    await toolingApprove(root, { agent: false, yes: true });
    commit(root);
    git(root, "checkout", "-q", "-b", "feature");
    write(root, { ".claude/skills/a/x.js": "3" });
    await toolingApprove(root, { agent: false, yes: true });
    expect(open(root)).toEqual([]);
    commit(root);
    expect(await scanSince(root, "main", { minSeverity: "medium" })).toBe(2);
    expect(io.err()).toMatch(/Approved skill was changed[\s\S]*agent-tooling\.lock\.json/);
  });
});
