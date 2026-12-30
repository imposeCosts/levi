# Choosing a backend

Part of the [levi README](../README.md).

**By default levi picks the agent per task.** It sorts roles into two tiers:

| tier | roles | picks |
|---|---|---|
| deep | fix, review, threat-model, plan, upgrade | the first available in `agents.deep` (default: claude-code, codex, anthropic-api, cursor, opencode, ollama; `grok` and `antigravity` only when you add them) |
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

## The eight backends

**This page describes the limits with `agents.lockdown: true`.** By default it is off, and Claude Code, Codex, opencode and Cursor keep their own tools: see [Agent lockdown](../README.md#agent-lockdown).

Every agent step can run on any of eight backends. They differ in who hosts the model, how you pay, and where your code goes.

| | **Existing agent CLI**: `claude-code`, `codex` (and `opencode`, `cursor`, `grok`, `antigravity`: see [opencode and Cursor](#opencode-and-cursor), [Grok](#grok) and [Antigravity](#antigravity)) | **API key / sign-in**: `anthropic-api` | **Local model**: `ollama` |
|---|---|---|---|
| Model | whatever your CLI uses (`backends.claudeCode.model` / `backends.codex.model` to override) | `claude-opus-5-5` by default (`backends.anthropic.model`, `.effort`) | any tool-calling model you pulled (`backends.ollama.model`, `.host`) |
| Auth | your existing `claude` / `codex` login; levi never sees a key | `ant auth login` profile or `ANTHROPIC_API_KEY` | none |
| Billing | your Claude / ChatGPT plan or the key that CLI uses | per token, on your Console organisation | free (your hardware) |
| Where code goes | that vendor's API | Anthropic's API | stays on the machine |
| Tools reach the agent via | the `levi mcp` server, started by the CLI per role. they get no built-in tools for files, commands or the web | in-process tool runner (SDK) | in-process tool loop |
| Sandbox | levi's tools only, no shell or web. Codex also runs in its own `read-only` sandbox, in an empty directory, for `fix` too | levi's own tools only | levi's own tools only |
| `.gitignore` enforced | yes, on every file access | yes | yes |
| Best for | everyday use on a dev machine, if you already have the CLI | CI and servers, or when you want effort, caching and refusal fallbacks under your control | air-gapped or sensitive code, cheap triage. Smaller models write weaker patches, but every patch still has to pass the same gates |

The safety properties are the same on every backend: deterministic gates decide, and agents only propose. A weaker model just gets more patches rejected.

## opencode and Cursor

| | `opencode` | `cursor` |
|---|---|---|
| Model | `backends.opencode.model` as `provider/model` (any provider you set up in opencode, including local Ollama models); default is opencode's own | `backends.cursor.model` (e.g. `gpt-5.5`, `composer-2.5`); default is your Cursor CLI's |
| Auth | your opencode provider logins (`opencode auth login`) | your Cursor login or `CURSOR_API_KEY` |
| Where code goes | the provider of the model you pick; nowhere with an `ollama/…` model | Cursor's servers |
| Tools | levi's MCP tools only: opencode's own read, edit, shell, web, subagent and question tools are denied, and only the levi MCP server is started, not the ones in your own opencode config | Cursor's own read/search tools plus levi's MCP tools; shell is never auto-approved |
| `.gitignore` enforced | yes, on every file access, as with Claude Code | ignored files are kept out of its working copy |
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

For each agent step, levi runs `claude -p` with a role-specific system prompt, with the lockdown `--tools ""` (no built-in Read, Grep, Edit or Bash), `--strict-mcp-config` pointing at `levi mcp --role <role> --all`, an allow-list of that role's tools, and `--max-turns`. Every file the agent touches goes through levi's tools, which honour `.gitignore`. Set `backends.claudeCode.model` to pin a model.

**ACP first, the command line as backup.** levi talks to Claude Code, Codex, opencode, Grok and Antigravity over the [Agent Client Protocol](https://agentclientprotocol.com): to opencode, Grok and Antigravity directly (`opencode acp`, `grok agent stdio`, `agy acp`), to Claude Code and Codex through the pinned adapters `@agentclientprotocol/claude-agent-acp` and `@agentclientprotocol/codex-acp`, which start your own `claude` (2.1.327 or newer) and `codex` (0.178.0 or newer). When ACP cannot start, for example because the program is too old, levi says so and uses the command line (`claude -p`, `codex exec`, `opencode run`, `grok -p`, `agy` in print mode) for the rest of the run. Once the agent has been given its task, a failure is not repeated that way: it may have changed files already, so it is treated like any other failure of an agent (see the top of this page).

The limits are the same both ways. With the lockdown: no built-in tools, only levi's MCP server, none of the project's settings, the same sandbox. Over ACP levi also refuses every permission request and offers the agent no file access or terminal. Cursor always uses its command line. levi deletes the sessions it made in opencode and Codex. Neither reports the number of turns. To use only the command line, in `~/.config/levi/config.yaml`:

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

## Codex

```bash
levi fix -b codex               # uses your codex login
```

levi needs Codex 0.178.0 or newer: the switches for its own tools were checked with that version, and an older one is reported as not available. For each run levi switches off Codex's shell, image viewer, web search, sub-agents, plugins and hooks, and each MCP server in your own Codex settings, by name. Codex works in an empty directory, so a repository's `.codex/` and `AGENTS.md` are not read, and it reads and edits the project only through levi's tools. Your model, provider and login stay as you set them.

With only `CODEX_API_KEY` and no `codex login`, the ACP adapter asks for a login. levi then uses `codex exec` and says so.

## Grok

```bash
npm i -g @xai-official/grok
grok login                      # or export XAI_API_KEY=…
levi fix -b grok
```

`grok` is the command-line tool of Grok Build, the new name of the Cursor desktop app. It is a separate backend: `cursor` still means `cursor-agent`, with your Cursor login. levi uses Grok only when you choose it with `-b grok` or add it to `agents.deep` or `backends.order`. Your code goes to xAI. It needs version 1.0.118 or a later 1.x.

Grok normally reads your whole Claude Code and Cursor setup, starts the MCP servers in it and runs its hooks. So levi gives it a temporary home directory with levi's settings only, and of your own files just the login (`~/.grok/auth.json`). The consequence is that custom models and other settings in your `~/.grok/config.toml` are not used; set the model with `backends.grok.model`. If your login needs an environment variable other than `XAI_API_KEY`, list it in `backends.grok.passEnv`. Grok gets no tools of its own, only levi's. levi also switches off Grok's telemetry and the upload of session traces. Grok still makes one or two small calls to its own model to name the session.

## Antigravity

```bash
curl -fsSL https://antigravity.google/cli/install.sh | bash
agy login
levi fix -b antigravity
```

`agy` is the command line of [Google Antigravity](https://antigravity.google/docs/ide/extensions/acp). levi uses it only when you choose it with `-b antigravity` or add it to `agents.deep` or `backends.order`. Your code goes to Google. It needs version 1.6.6 or a later 1.x: `agy acp` ignored permission rules before 1.5.30, and 1.6.6 is the version levi's limits were checked with.

**Limits.** Antigravity gets no tools of its own for files, commands, the web or subagents, only levi's. It normally reads your MCP servers, plugins, hooks, rules and permissions from `~/.gemini`, so levi gives it a temporary home directory with levi's settings only. Of your own files it gets the login, and from your `settings.json` just `modelProvider` and `gcp`, which say what account you use. Custom models and other settings are not used; set the model with `backends.antigravity.model` (`agy models` lists them). Over ACP levi first asks `agy agents` whether it finds levi's limited agent, because `agy acp` silently uses its normal one, with a shell, when it does not. It also makes one small extra call to a Gemini Flash model, and levi switches telemetry off with `--disable-telemetry`; the command line has no such option, so there your account's own setting applies.

**Login.** On a desktop `agy login` can put the login in the system's keyring, which levi's sandbox does not let agents reach. levi needs it in the file `~/.gemini/antigravity-cli/antigravity-oauth-token`. Antigravity uses that file when there is no keyring, for example over SSH. Its program also knows a variable `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, which Google does not document and which was not tried with a login:

```bash
AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 agy login
```

**Gemini API key.** Set `"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json` and export `GEMINI_API_KEY`. The key alone has no effect, as in Antigravity itself. Other variables go in `backends.antigravity.passEnv`. Google Cloud's application default credentials were not tried.

## Ollama

```bash
ollama serve & ollama pull qwen3-coder
levi scan -b ollama            # nothing leaves the machine
```
