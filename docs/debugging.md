# Debugging: watching levi and the agent

Part of the [levi README](../README.md).

Every command writes an **event log** of the run to `.levi/.work/logs/<run>.jsonl` (git-ignored; the last 50 runs are kept). It records:

| event | contents |
|---|---|
| `run.start` / `run.end` | command, arguments, exit code, duration |
| `log` | every progress line the command printed |
| `exec.start` / `exec.end` | each program levi ran (scanners, git, package managers, `claude`, `codex`, `opencode`, `cursor-agent`, `grok`, `agy`): arguments, exit code, duration, stderr tail on failure |
| `agent.start` / `agent.end` / `agent.error` | one span per agent invocation: role, backend, label (e.g. the finding), full system prompt and task, final answer, duration |
| `agent.init` | model, plus tool count and MCP server status (Claude Code; Cursor reports the model only). `mcp levi: failed` means the agent cannot reach levi's tools |
| `agent.text` / `agent.thinking` | what the agent says between tool calls (thinking only where the backend returns it) |
| `tool.call` / `tool.result` | every tool call with its input, result, size, duration and errors (refused paths, invalid input), including calls made through the MCP server that Claude Code, Codex, opencode, Cursor, Grok and Antigravity start |
| `agent.usage` | turns, input / cached / output tokens, cost (Claude Code), stop reason; `agent.end` and `run.end` carry the totals |

Each event carries the run id, a sequence number, `ms` since the run started, and the agent number (`a1`, `a2`, ...), so parallel agents (e.g. verifier votes) stay apart. Known secret formats (API keys, GitHub/GitLab/Slack/npm tokens, AWS keys, private keys, JWTs) are masked before anything is written or printed. Turn file logging off with `--no-event-log`.

**Every agent call is announced**, with or without `--debug`. Each backend has its own icon: ✻ Claude Code, ✻ Claude API, ◎ Codex, ▣ opencode, ⬢ Cursor, ◇ Grok, ▲ Antigravity, ◉ Ollama. The "calling" line says where the code goes: the provider (Anthropic, OpenAI, Cursor, xAI, Google, the opencode provider) or "on this machine" for a local model. While the agent works, a status line at the bottom shows the elapsed time, the number of tool calls and what the agent is doing now (with several agents in parallel, it counts them by backend). It is shown only in a terminal, not in CI or with `--debug`.

When the agent finishes, a line gives its time and **token usage**, and the command ends with a total. Claude Code reports cost; opencode reports tokens, and cost when the provider gives one; the API and Ollama report tokens; Cursor reports whatever its CLI returns; Codex and Antigravity report tokens; Grok reports tokens, and cost when it knows all of it:

```
↗ calling ✻ Claude Code · verify agent · vote opengrep:11626e9 levi.js.sql-string-building (→ Anthropic)
⠹ ✻ Claude Code verify agent 12s · 3 tool calls · → read_file src/db.js
✓ ✻ Claude Code · verify agent · vote opengrep:11626e9 levi.js.sql-string-building · 13s · 4 turns · in 6.8k · cache 6.0k · out 885 · $0.0734
↗ calling ◉ Ollama · verify agent · vote opengrep:9ce4f80 levi.js.sql-string-building (on this machine, qwen3-coder)
✓ ◉ Ollama · verify agent · vote opengrep:9ce4f80 levi.js.sql-string-building · 41s · 4 turns · in 2.6k · out 570
Σ tokens: 2 agent runs · 8 turns · in 9.4k · cache 6.0k · out 1.5k · $0.0734
```

The ⠹ status line is redrawn in place and disappears when the agent finishes.

`levi logs` lists tokens and cost per run.

**Watch it live** with `--debug` (a global option, before or after the command):

```bash
levi --debug fix --max 1
levi --debug-full scan                # also prints prompts, replies and tool results in full
LEVI_DEBUG=1 levi deps --dry-run    # same as --debug
```

```
+   0.2s [a1] ▶ agent fix · claude-code · opengrep:0db2a27 levi.js.sql-string-building src/db.js:4 attempt 1 (system 2.6k, prompt 684 chars)
+   4.6s [a1]   ⚙ claude-opus-5-6 · 3 tools mcp levi: connected
+   4.8s [a1]   → read_file {"path":"src/db.js"} (mcp)
+   4.8s [a1]   ← read_file 329 chars, 4ms
+  12.1s [a1]   → edit_file {"path":"src/db.js","old_text":"db.query(\"SELECT * FROM users WHERE name = '\" + req…
+  13.5s [a1]   → rescan {"files":["src/db.js"]} (mcp)
+  13.6s [a1]   ← rescan 27 chars, 139ms
+  20.4s [a1]   💬 The SQL injection in `GET /user` is fixed, and the rescan of `src/db.js` reports no findings…
+  20.5s [a1]   Σ 9 turns · in 6.8k · cache 33.7k · out 1.7k · $0.0951 · stop: end_turn
+  21.0s [a1] ■ agent done 20.8s
+  21.2s [a2] ▶ agent review · claude-code · blind review opengrep:0db2a27 (system 1.8k, prompt 553 chars)
```

**Read or follow a log** with `levi logs`:

```bash
levi logs                              # recent runs: command, time, exit, agents, tool calls (errors), cost
levi logs latest                       # replay the last run
levi logs latest --full -a 2           # agent 2 only, prompts and results in full
levi logs 145318 -t agent.text,tool.call   # a run by part of its id, only some event types
levi logs -f                           # follow the newest run from another terminal until it ends
levi logs latest --json | jq 'select(.type=="tool.result" and .isError)'
```

The log holds what the agent saw: prompts, file contents it read, diffs. It stays on your machine under the git-ignored `.levi/.work/`; check it before you share one.
