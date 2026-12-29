# Choosing a backend

Part of the [levi README](../README.md).

**By default levi picks the agent per task.** It sorts roles into two tiers:

| tier | roles | picks |
|---|---|---|
| deep | fix, review, threat-model, plan, upgrade | the first available in `agents.deep` (default: claude-code, codex, anthropic-api, cursor, opencode, ollama) |
| light | verify, deps, test | a local model first when one is available (`agents.preferLocal`), then the deep backend's cheaper `lightModel` (Claude Code `sonnet`, API `claude-sonnet-5-6`) |

On top of that:

- the blind review runs on **a different backend from the fix** when you have two, so one model's blind spot does not pass its own patch;
- with several backends, **verifier votes are spread across them** (`agents.spreadVotes`);
- when a backend fails because of a rate limit, sign-in or availability, levi **falls back** to the next one and says so (`↪ falling back to ◎ Codex`). An agent that edits code falls back only if it had not changed anything yet. A usage-limit notice returned as the agent's answer ("You've hit your 5-hour limit · resets …") counts as a rate limit too;
- when no backend can run, `levi fix` **pauses** after two findings in a row refused for usage or login and says how many were left unattempted; `levi secure --apply` pauses the same way and resumes later with `--resume`;
- pin a role in your own config: `agents: { roles: { verify: ollama, fix: codex } }`; `agents.mode: single` uses `backends.order` for everything; `-b <name>` forces one backend for a single command.

`levi doctor` prints the table: which agent and model each role gets, and where the code goes.

## A model per finding

`levi fix`, and the code fixes of `levi secure`, look at each finding before they pick a model. Plain code decides, no model:

| finding | fix starts on | its test starts on |
|---|---|---|
| **easy**: cookie flags (CWE-614, 1004, 1275), a missing framing header (CWE-1021), links to other sites (CWE-1022) | the light model | the light model |
| **normal**: everything else | the strong model | the light model |
| **hard**: login, access control, cryptography, race conditions, deserialization, critical severity, or a file name such as `session.ts` | the strong model | the strong model |

- When a check rejects a light model's work, **the strong model takes over** with the reason. It keeps all its own tries, so an easy fix gets one attempt more than `fix.retries`. A light model also cannot close a finding as a false positive.
- The review always runs on a strong model.
- "Light" and "strong" are the `lightModel` and `model` of the backends you already use. levi adds no backend, and a role you pinned stays on its backend.
- The rules read the weakness type, severity and file name, never the finding's text or your code. What an agent found by reading code is never "easy", because the code could have talked it down.

This is on by default. To let the role alone decide, as before, switch it off:

```yaml
# ~/.config/levi/config.yaml, or .levi/config.yaml for one project (your own file wins)
agents:
  routing: off     # on | off
```

`-b` and `agents.mode: single` also switch it off.

### What it saves

Measured on 2026-12-28 with Claude Code, `opus` as the strong model and `sonnet` as the light one, each run with a fix, a test and a review:

| findings | runs each way | routing off | routing on | difference |
|---|---|---|---|---|
| easy (2 cases) | 6 | $3.00, about $0.50 a fix | $2.39, about $0.40 a fix | **20% less** |
| hard (3 cases) | 3 | $1.44, about $0.48 a fix | $1.71, about $0.57 a fix | 19% more |

- Every run fixed the vulnerability, with routing on and off.
- On easy findings the fix agent alone cost about half ($0.11 instead of $0.22). The review costs the same either way, so the total falls less.
- Hard findings cost more because the strong model also writes their test. In these runs that did not improve a result.
- For everything else the first attempt costs the same as before; only a rejected test now goes to the strong model, which costs more.
- So the saving depends on how many easy findings a project has, and that list is short. A project with mostly hard findings pays more with routing on.

These are few and small cases, a first indication and not a promise. `levi doctor --routing` shows the numbers for your own project; details are in [EVALS.md](../EVALS.md#results-so-far).

levi says why it chose a model, and keeps the result of every fix and test attempt, with routing on or off, in `.levi/private/routing.jsonl`: weakness type, language, model, which check rejected it, cost and time. No code, paths or finding text, and nothing is sent. `levi doctor --routing` sums it up.

## The six backends

Every agent step can run on any of six backends. They differ in who hosts the model, how you pay, and where your code goes.

| | **Existing agent CLI**: `claude-code`, `codex` (and `opencode`, `cursor`: [see below](#opencode-and-cursor)) | **API key / sign-in**: `anthropic-api` | **Local model**: `ollama` |
|---|---|---|---|
| Model | whatever your CLI uses (`backends.claudeCode.model` / `backends.codex.model` to override) | `claude-opus-5-5` by default (`backends.anthropic.model`, `.effort`) | any tool-calling model you pulled (`backends.ollama.model`, `.host`) |
| Auth | your existing `claude` / `codex` login; levi never sees a key | `ant auth login` profile or `ANTHROPIC_API_KEY` | none |
| Billing | your Claude / ChatGPT plan or the key that CLI uses | per token, on your Console organisation | free (your hardware) |
| Where code goes | that vendor's API | Anthropic's API | stays on the machine |
| Tools reach the agent via | the `levi mcp` server, started by the CLI per role. Claude Code gets no built-in tools at all; Codex keeps its own shell | in-process tool runner (SDK) | in-process tool loop |
| Sandbox | Claude Code: levi's tools only, no Bash or web. Codex: `read-only`, or `workspace-write` for `fix`, working on a copy that holds only non-ignored files | levi's own tools only | levi's own tools only |
| `.gitignore` enforced | Claude Code: yes, on every file access. Codex: ignored files are kept out of its working copy, but its shell could still read other paths | yes | yes |
| Best for | everyday use on a dev machine, if you already have the CLI | CI and servers, or when you want effort, caching and refusal fallbacks under your control | air-gapped or sensitive code, cheap triage. Smaller models write weaker patches, but every patch still has to pass the same gates |

The safety properties are the same on every backend: deterministic gates decide, and agents only propose. A weaker model just gets more patches rejected.

## opencode and Cursor

| | `opencode` | `cursor` |
|---|---|---|
| Model | `backends.opencode.model` as `provider/model` (any provider you set up in opencode, including local Ollama models); default is opencode's own | `backends.cursor.model` (e.g. `gpt-5.5`, `composer-2.5`); default is your Cursor CLI's |
| Auth | your opencode provider logins (`opencode auth login`) | your Cursor login or `CURSOR_API_KEY` |
| Where code goes | the provider of the model you pick; nowhere with an `ollama/…` model | Cursor's servers |
| Tools | levi's MCP tools only: opencode's own read, edit, shell, web, subagent and question tools are denied, and only the levi MCP server is started, not the ones in your own opencode config | Cursor's own read/search tools plus levi's MCP tools; shell is never auto-approved |
| `.gitignore` enforced | yes, on every file access, as with Claude Code | ignored files are kept out of its working copy, as with Codex |
| Repository config | ignored (`OPENCODE_DISABLE_PROJECT_CONFIG`): a repo's own `opencode.json` or `.opencode/` plugins could otherwise loosen permissions or run code | the repo's `.cursor/` (hooks, rules, permissions, MCP servers) is moved aside for the run and put back afterwards |
| Usage | tokens per step, cost when the provider reports one | whatever Cursor reports; "usage not reported" otherwise |

opencode is last in the default `backends.order`; Cursor is not in it at all until you choose it with `-b cursor` or add it to `backends.order`.

```bash
levi scan -b opencode                       # model from backends.opencode.model
levi secure -b cursor
```

## Running with Claude

There are three ways to use levi with Claude.

**1. levi drives Claude Code (default).** If `claude` is on PATH and logged in, levi uses it:

```bash
claude                            # once: log in
levi fix -b claude-code         # or leave -b out: claude-code is first in backends.order
```

For each agent step, levi runs `claude -p` with a role-specific system prompt, `--tools ""` (no built-in Read, Grep, Edit or Bash), `--strict-mcp-config` pointing at `levi mcp --role <role> --all`, an allow-list of that role's tools, and `--max-turns`. Every file the agent touches goes through levi's tools, which honour `.gitignore`. Set `backends.claudeCode.model` to pin a model.

**ACP first, the command line as backup.** levi talks to Claude Code and opencode over the [Agent Client Protocol](https://agentclientprotocol.com): to opencode directly (`opencode acp`), to Claude Code through the pinned adapter `@agentclientprotocol/claude-agent-acp`, which starts your own `claude` (2.1.327 or newer). When ACP cannot start, for example because the program is too old, levi says so and uses the command line described above for the rest of the run. Once the agent has been given its task, a failure is not repeated that way: it may have changed files already, so it is treated like any other failure of an agent (see the top of this page).

The limits are the same both ways: no built-in tools, only levi's MCP server, none of the project's settings, the same sandbox. Over ACP levi also refuses every permission request and offers the agent no file access or terminal. Codex and Cursor always use their command line. With opencode, levi deletes its session afterwards, and the number of turns is not reported. To use only the command line, in `~/.config/levi/config.yaml`:

```yaml
backends:
  transport: cli      # default: acp
```

See [Limitations](limitations.md#agents-backends-and-fixes).

**2. levi calls the Claude API directly.** No Claude Code needed:

```bash
ant auth login                    # browser sign-in to the Claude Console (or: export ANTHROPIC_API_KEY=…)
levi scan -b anthropic-api
```

This uses the Anthropic TypeScript SDK's tool runner with adaptive thinking, `effort` (default `high`), a cached system prompt and server-side refusal fallbacks. API usage is billed to the Console organisation you signed in to, not to a claude.ai plan.

**3. You drive, from inside Claude Code.** Ask Claude Code to run `levi scan`, `levi fix …` and so on in your repo, and read the reports with it. To give an interactive Claude Code session levi's tools directly (rescan, run_tests, package_evidence, …), register the MCP server:

```bash
claude mcp add levi -- levi mcp --role verify --root "$PWD" --state "$PWD"
```

`--role` picks the tool set (`verify`, `fix`, `test`, `review`, `deps`, `threat-model`, `plan`), and `--all` also exposes tools that duplicate Claude Code's own. In an interactive session Claude Code still has its own Read/Grep/Bash, which levi cannot restrict, so ignored files are protected only on the levi side there. Use Claude Code's own permission rules (e.g. `"deny": ["Read(./.env)"]`) for those.

## Codex and Ollama

```bash
levi fix -b codex               # uses your codex login; read-only sandbox except for the fix role
ollama serve & ollama pull qwen3-coder
levi scan -b ollama            # nothing leaves the machine
```
