# levi

[![ci](https://github.com/imposeCosts/levi/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imposeCosts/levi/actions/workflows/ci.yml)

Part of [imposeCosts](https://github.com/imposeCosts): impose costs on attackers. Named after Levi, the biblical tax collector.

A local security agent for one repository at a time. It:

- profiles the project: stack, CI/CD coverage, earlier pentest and bug-bounty reports, a threat model you confirm;
- runs real scanners (opengrep/semgrep, gitleaks, osv-scanner, trivy, zizmor) and its own CI/CD pipeline checks;
- keeps a findings ledger with SLA dates and OWASP Top 10:2025 / ASVS 5.0 mapping;
- patches findings on a separate branch, each patch proven by a regression test another agent writes;
- updates dependencies only after a supply-chain gate checks every new version;
- `levi secure` runs it all and writes a fix plan for you to review; `--apply` carries it out on one branch;
- leaves a security context for people and coding agents (`.levi/SECURITY_CONTEXT.md`, an `AGENTS.md` / `CLAUDE.md` section, an SBOM);
- handles legacy code: baselines, end-of-life runtimes and frameworks, gated upgrades (`levi upgrade`), monorepos.

**Bring your own agent for local work.** levi ships no model of its own: the work runs through whichever agents you already have — **Claude Code**, **Codex**, **opencode**, **Cursor**, **Grok**, **Google Antigravity**, the **Anthropic API**, or a local **Ollama** model. levi picks one per task and `levi doctor` shows the choice; [Choosing a backend](#choosing-a-backend) explains the tiers, the fallbacks and where each one sends your code.

```
secure = init ──► scan + verify ──► deps gate ──► CI/CD + earlier reports ──► plan agent ──► plan for you to review

init ──► scan ──► triage ──► fix ──► verify ──► branch / patches / draft PR
                                       │
deps ──► candidates ──► supply-chain gate ──► apply in worktree ──► lockfile diff gate ──► commit
```

## Quick start

```bash
git clone https://github.com/imposeCosts/levi.git && cd levi
corepack enable && pnpm run bootstrap     # builds levi, then offers to install the scanners
mkdir -p ~/.local/bin && ln -sf "$PWD/dist/cli.js" ~/.local/bin/levi
cd ~/code/my-app
levi go                                   # check, fix on a separate branch, offer a draft pull request
```

You need Node ≥ 22, git, and one agent that is installed and signed in, such as Claude Code ([all six](#3-at-least-one-agent-backend)). [`levi go`](#the-easy-way-levi-go) says where your code goes and asks before it starts. To see a plan before anything is fixed, run [`levi secure`](#one-command-levi-secure) instead.

## Architecture

Scanners, gates, git and package managers are plain code. An LLM is called only where judgement is needed, and code checks what it returns before anything is committed. The module map, the agent roles with their tools, and the data flow of every command: [Architecture](docs/architecture.md).

## Install

levi is a Node CLI (Node ≥ 22, pnpm ≥ 11) that drives scanners and agents you install. Nothing is downloaded at scan time.

### 1. levi itself (macOS and Linux)

```bash
corepack enable                       # provides the pnpm version pinned in package.json (or: npm i -g pnpm)
git clone https://github.com/imposeCosts/levi.git && cd levi
pnpm run bootstrap                    # install (frozen lockfile) → build → `levi setup` for the scanners
mkdir -p ~/.local/bin && ln -sf "$PWD/dist/cli.js" ~/.local/bin/levi   # put `levi` on PATH
levi --version
```

`~/.local/bin` is where `levi setup` puts the scanners too; if it is not on your `PATH`, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile. The link points at this checkout, so `pnpm run build` updates it. (`npm link` works as well. pnpm 11+ has no `pnpm link --global`.) Or skip the link: `alias levi="node $PWD/dist/cli.js"`.

levi's own dependencies are under the same supply-chain rules it applies to yours. `pnpm-workspace.yaml` sets:

| setting | value | effect |
|---|---|---|
| `minimumReleaseAge` | `10080` (7 days) | pnpm will not resolve a version published less than 7 days ago |
| `minimumReleaseAgeStrict` | `true` | fail instead of falling back to a younger version |
| `minimumReleaseAgeIgnoreMissingTime` | `false` | fail closed when the registry has no publish time |
| `strictDepBuilds` + `allowBuilds` | `true`, `esbuild: false` | no dependency install script runs unless listed with `true` (none are) |
| `overrides` with `:optional` | `@anthropic-ai/claude-agent-sdk-*`, `@openai/codex-*`: `"-"` | the Claude Code and Codex programs bundled with the ACP adapters are not installed; levi uses your own `claude` and `codex` |

`pnpm install --frozen-lockfile` installs exactly `pnpm-lock.yaml`. When you update a dependency, pnpm picks the newest version that is at least 7 days old.

### 2. Scanners: `levi setup`

```bash
levi setup --dry-run                # what would be installed, from which release, verified how
levi setup                          # tick what to install (-y: the usual tools, without asking)
levi setup opengrep zizmor --force  # (re)install specific tools
levi setup guarddog                 # heuristics for malicious packages (120 MB, needs uv)
levi setup opengrep-rules           # more code scanning rules; their licence limits selling
levi setup trailofbits-rules        # and those of Trail of Bits (AGPL 3.0)
levi setup --semgrep-rules          # and Semgrep's own, for internal use only
levi update                         # newer versions of what levi installed, and newer malware rules
```

`levi setup` installs **opengrep, gitleaks, osv-scanner, trivy, zizmor, yara-x** with **yara-rules** and, on Linux, **codegraph** from their GitHub releases, with the same rules as the dependency gate:

At a terminal, `levi setup` first shows a list of what is not installed yet. The tools above start ticked; **joern**, **guarddog** and the **Trail of Bits skills** start unticked. Space switches one on or off. With `-y` or without a terminal there is no list, and only the tools above are installed.

- **Cooldown**: it uses the newest stable release published at least 7 days ago (`cooldownDays` from `.levi/dep-policy.yaml`, or `--min-age <days>`). Drafts and pre-releases are skipped. A newer release that is still too young is shown as skipped.
- **Verified**: the download's SHA-256 must match GitHub's per-asset digest, or the release's checksums file. A release with neither is refused. When a release ships a cosign signature (opengrep does) and `cosign` is installed, the signature is checked against the project's release workflow identity. `--require-signatures` makes that mandatory.
- **Rules**: more rules for code scanning are optional: `levi setup opengrep-rules` or `trailofbits-rules`, at a pinned commit ([Rules](#rules)).
- **No scripts**: no `curl | bash`. Binaries go to `~/.local/share/levi/tools/<tool>/<version>/` and are linked from `~/.local/bin`. A file there that levi did not create is left alone. Release lookups use `gh` when it is logged in (higher rate limit), otherwise the public API.
- **Kept up to date**: old rules find less and say nothing. So before `scan`, `secure`, `go` and `deps`, levi asks whether to update when the last `levi update` was 7 days ago. Set `updates: { remindDays: 30 }` in `~/.config/levi/config.yaml` for another interval, or 0 for never. It does not ask in CI, and what you installed in another way it only names.
- **Your own rules**: name rule folders in `scanners.rules` in your own config; `levi update` pulls them when they are git checkouts. Rule packs stay at their pinned commit.
- Linux and macOS, x86_64 and arm64. Tools already on `PATH` are left alone unless you pass `--force`; the YARA rules, new every week, are brought up to date each time.

| tool | used for | needed |
|---|---|---|
| git | worktrees, diffs, commits | yes (from your OS) |
| opengrep (or semgrep) | SAST | yes, one of them |
| gitleaks | secrets | recommended |
| osv-scanner | vulnerable dependencies | recommended |
| trivy | IaC misconfiguration (and SCA without osv-scanner) | optional |
| zizmor | GitHub Actions security (replaces levi's built-in workflow rules when present) | optional |
| yara-x (`yr`) and yara-rules | known malware in the files of packages | recommended |
| codegraph | the code index for agents (Linux) | recommended |
| joern | data flow for agents (Linux) | optional |
| cosign | verifying opengrep's release signatures during `setup` | optional |
| pdftotext (poppler) | reading PDF security reports in `init` | optional |
| gh | draft PRs, GitHub malware advisories, release lookups | optional |
| npm / pnpm / uv / poetry / go / cargo / bundler / composer | applying updates for that ecosystem | per ecosystem |

semgrep works as a fallback for opengrep (`pipx install semgrep`; avoid the snap package, whose confinement blocks `/tmp` and hidden directories). To install opengrep without `levi setup`: [by hand](docs/optional-tools.md#installing-opengrep-by-hand).

### 3. At least one agent backend

Pick one or more (see [Choosing a backend](#choosing-a-backend)):

| backend | macOS | Linux | then |
|---|---|---|---|
| Claude Code | `curl -fsSL https://claude.ai/install.sh \| bash` or `npm i -g @anthropic-ai/claude-code` | same | run `claude` once and log in |
| Codex | `npm i -g @openai/codex` | same | run `codex` once and log in |
| opencode | `curl -fsSL https://opencode.ai/install \| bash` or `brew install sst/tap/opencode` | `curl -fsSL https://opencode.ai/install \| bash` | `opencode auth login` for your provider, then set `backends.opencode.model` (e.g. `anthropic/claude-opus-5-5`, `ollama/qwen3.8:27b`) |
| Grok | `npm i -g @xai-official/grok` | same | `grok login` (or `XAI_API_KEY`) |
| Antigravity | `curl -fsSL https://antigravity.google/cli/install.sh \| bash` | same | `agy login`, or a Gemini API key ([details](docs/backends.md#antigravity)) |
| Cursor | `curl https://cursor.com/install -fsS \| bash` | same | `cursor-agent login` (or `CURSOR_API_KEY`) |
| Anthropic API | `brew install anthropics/tap/ant` | see the [ant CLI quickstart](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart) | `ant auth login` (or set `ANTHROPIC_API_KEY`) |
| Ollama | `brew install ollama` | `curl -fsSL https://ollama.com/install.sh \| sh` | `ollama pull qwen3-coder` |

### 4. Optional keys

- `SOCKET_API_KEY` adds Socket.dev alerts to the dependency gate.
- `gh auth login` enables GitHub malware advisories, `levi pr` and `--pr`.

Keys are read from the environment only. They are never written to `.levi/`, never put in prompts, and are stripped from the environment of every child process (scanners, package managers, tests) unless that process needs one. Stripped:

- the major LLM vendors' variables;
- anything ending in `_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_PASSPHRASE` or `_CREDENTIALS`;
- AWS profile and credential-file variables, npm auth config, and `SSH_AUTH_SOCK` (kept only for `git push`).

An agent CLI keeps its own login variables (`ANTHROPIC_*`/`CLAUDE_*`, `OPENAI_*`/`CODEX_*`, `OPENCODE_*`, `CURSOR_*`, `XAI_API_KEY` for Grok, `GEMINI_API_KEY` for Antigravity).

If opencode reads a provider key from the environment (for example `OPENROUTER_API_KEY`) instead of `opencode auth login`, list it in `backends.opencode.passEnv` in your own `~/.config/levi/config.yaml`. When your opencode settings name such a variable for the chosen model (`{env:NAME}`) and levi would withhold it, `levi doctor` shows opencode as not ready and prints the line to add; levi reads those settings for the names only.

Then check everything:

```bash
levi doctor
```

### 5. Optional tools

All of these are off until you install or configure them, except CodeGraph, which `levi setup` installs on Linux. How to set each one up and what it sends: [Optional tools](docs/optional-tools.md).

- [**Code index**](docs/optional-tools.md#the-code-index) (CodeGraph, Joern): agents can ask who calls a function or where a value flows. Runs on your machine, Linux only.
- [**gh-secure**](docs/optional-tools.md#security-settings-on-github-gh-secure): reports security settings that are off on GitHub. levi only reads them.
- [**`scanners.github`, `scanners.releases`**](docs/optional-tools.md#who-can-change-the-code-on-github-and-releases-you-did-not-make): who can change the code, and published versions you did not make. The second sends the names of your public packages to their registries.
- [**Trail of Bits skills**](docs/optional-tools.md#trail-of-bits-skills): extra guidance for levi's agents, also when they judge a dependency (`levi deps`).
- [**Tariff**](docs/optional-tools.md#security-knowledge-from-tariff): imposeCosts' security knowledge server (OWASP, CWE, CVE, KEV). Gets search words, ids and package names, never code.
- [**cve-mcp-server**](docs/optional-tools.md#live-cve-triage-from-cve-mcp-server): live CVE lookups. **Do not install it from PyPI**: that name there is an unrelated project.

## The easy way: `levi go`

```bash
cd my-app && levi go
```

For people who build an app, perhaps with a coding assistant, and do not work in security. It uses the same checks, gates and reviews as `levi secure --apply`, in plain words:

1. It says what it will do, where your code goes and when it stops, and asks once. If opengrep, gitleaks or osv-scanner is missing, it installs them.
2. It asks who can open the app, if it does not know yet.
3. It checks the app and sorts the results into **Fix now**, **Can wait** and **Needs you**. Each says what could happen; what needs you has steps, for example to replace a leaked key.
4. It fixes what it can on a separate branch. Your files stay as they are.
5. With `gh` and a repository on GitHub, it shows the commits and asks whether to open a draft pull request. Else it says how to use the branch.

It starts no new fixes after 60 minutes of fixing (`--max-minutes`), or once the agent reports $5 for them (`--budget`). The check itself is not limited. **Only some agents report a cost**: Claude Code does, and opencode and Cursor sometimes; for the others only the time limit works. Run `levi go` again to continue after a limit.

Without tests in the project levi cannot see whether a fix broke something, and says so. Technical messages are kept off the screen: `levi logs latest` or `--verbose` shows them. `--yes` skips the first question; `--auto` asks nothing and opens the draft pull request, unless you add `--no-pr`.

## One command: `levi secure`

```bash
levi secure                            # every check, then a fix plan for you to review; changes no code
levi secure --apply                    # carry out that plan, on branch levi/secure-<stamp>
levi secure --apply --only now         # only the "now" items
levi secure --apply --resume           # continue a run that stopped at its budget
levi secure --auto --budget 5 --max-minutes 60   # all of it without a question, then a draft PR
```

`secure` runs the project profile and threat model, the scanners and agents that read your code, the dependency gate as a dry run, and the CI/CD and earlier-report checks. A plan agent then turns the results into ordered work items: now, next or later, with the reason, the change and the effort. The commands in the plan come from levi, not from the agent, so text planted in the repository cannot get a command into it. The plan is written to `.levi/private/reports/`.

`--apply` asks once, then works through the plan on one worktree and branch. Your checkout is not touched, and nothing is pushed unless you pass `--pr` or `--auto`, or set `output.draftPr: true`.

**It costs agent tokens without a limit** unless you add `--budget <usd>` and `--max-minutes <n>`. A budget only works with agents that report a cost, which the Anthropic API, Codex, Antigravity and Ollama do not, and Grok only sometimes: use `--max-minutes` for those.

`--auto` works with every command: levi asks nothing, and `secure`, `fix`, `deps`, `upgrade` and `dependabot` also **push their branch and open a draft pull request**, unless you add `--no-pr`. It skips no check.

In a folder of repositories, `levi secure` asks which ones and runs once for each. What each step does, what `--apply` can and cannot fix, and all of `--auto`: [One command: `levi secure`](docs/secure.md).

## Running it on a repository

levi works on the git repository in the current directory (or `-C <path>`). It needs a clean-enough checkout: patches start from `HEAD`, on their own branch and worktree, so uncommitted changes are never touched (`fix` warns about them).

```bash
levi doctor                    # tools, backends, keys, .levi state
levi init                      # project profile and threat model: an agent drafts them, you confirm
levi scan                      # scanners → agents read your code → agents verify what is new
levi scan --no-verify          # scanners and ledger only: no agent, no LLM calls (fast; e.g. CI)
levi report                    # summary, SLA, OWASP Top 10 / ASVS breakdown
levi fix                       # patch open findings on branch levi/fix-<stamp>
levi pr                        # push the branch and open a draft PR
levi deps --dry-run            # gate vulnerable-dependency fixes without changing anything
levi status                    # what is open, what waits for you, and what to do next
```

- Every command by task, and the exit codes for CI: [Commands](docs/commands.md).
- What `init` asks, what `scan` reads, sends and costs, and how to switch each part off: [Scanning](docs/scanning.md).

`levi scan` sends your code to your strongest model's provider, unless that model is local: `--no-hunt` stops agents from reading the code for bugs, and `--no-verify` runs no agent at all.

### Fixes and pull requests

`levi fix` never merges: your current branch is left as it is, and the commits stay on `levi/fix-<stamp>`. `levi pr` shows the title, the description and every commit, and asks before it pushes and opens a draft pull request, or updates the one that is open. In a public repository the description is public: it explains what was fixed, but leaves out findings that are still open.

How it handles existing pull requests, what the description says, commit details and `levi undo`: [Pull requests](docs/pull-requests.md).

### What lives in `.levi/`

Commit the folder: what the team shares is in it, and git ignores the rest. Findings and reports are private by default, because they describe weaknesses that are still open and can say how to attack them.

Projects set up before the rename from seccli have a `.seccli/` folder instead: move it with `git mv .seccli .levi`. Built-in rule ids changed from `seccli.*` to `levi.*`, so the first scan after the move reports those findings again under new fingerprints.

| file | contents |
|---|---|
| `project.yaml` | detected stack plus your answers: exposure, data sensitivity, auth model, deploy target, ASVS level, test command; `ciSecurity` summarizes the CI/CD check |
| `prior-reports.yaml` | findings from earlier security reports, only if you choose `reports.store: repo` |
| `threat-model.yaml` / `.md` | assets, entry points, trust boundaries, threats (STRIDE + OWASP), open questions; the `.md` also summarizes CI/CD coverage and earlier reports (counts only, unless the findings are stored in the repo) |
| `config.yaml` | backends, scanners and rule packs, triage, fix and regression-test settings |
| `dep-policy.yaml` | cooldown, Scorecard minimum, Socket alert lists, deny / trusted packages |
| `suppressions.yaml` | accepted risks: matcher + reason + owner + expiry |
| `agent-tooling.lock.json` | approved skills, MCP servers and hooks, by content (`levi tooling approve`) |
| `SECURITY_CONTEXT.md` | the project's security context for people and coding agents (`levi context`) |
| `sbom.cdx.json` | CycloneDX SBOM, from `levi context --sbom` and `secure --apply` |
| `private/findings.json` | **not in git.** The ledger: status, first/last seen, SLA due date, owner hint, verification votes, fix branch |
| `private/reports/` | **not in git.** One Markdown report per run, plans, plus `patches-*/` from `fix` / `deps` / `upgrade` / `secure --apply` |
| `private/prior-reports.yaml` | **not in git.** Findings from earlier security reports, unless you choose `reports.store: repo` |
| `.work/` | **not in git.** Scratch; `.work/logs/` holds the event log of the last 50 runs, `.work/runs/` the `secure --apply` runs, `.work/eol/` and `.work/kev/` the cached end-of-life data and known-exploited list |

`threat-model.yaml`, `threat-model.md`, `SECURITY_CONTEXT.md` and `suppressions.yaml` are shared, and they name open threats and accepted risks. Read them before you commit them to a public repository; `levi init` says so when GitHub tells it that yours is public.

**Sharing findings with the team.** In a private repository you may want one ledger for everybody:

```bash
levi findings            # where they are now
levi findings shared     # move them to .levi/findings.json and .levi/reports/, to commit
levi findings private    # move them back to .levi/private/
```

The choice is saved as `findings.store` (`local` or `repo`) in `.levi/config.yaml`. Changing that setting by hand moves nothing: files stay where they are until you run the command. With private findings each person and each CI run has a ledger of its own, so a false positive that one person's scan rejected is checked again on another machine. Accepted risks in `suppressions.yaml` still count for everybody.

**Projects from before 0.2.0** have findings in the shared place. levi asks once at a terminal, and otherwise goes on as before with a warning. After a move, commit the deletion of the old files. Older commits still have them: levi does not rewrite history.

### Your config and the repository's config

Settings come from two places: your own `~/.config/levi/config.yaml` (`$XDG_CONFIG_HOME/levi`), which only you write, and the repository's `.levi/config.yaml`, which anyone who can commit can write. The repository wins, except in two places:

- **Which agents you use and how they are set up** (`agents`, `backends`) is yours: your file overrides the repository's. Put your backend order, models and per-role choices there.
- **Settings that run commands or send data** come from the repository only if you approve them: `fix.testCommand`, `fix.regressionTests.fileCommand`, `browser.start`, `fix.worktreeDir` outside the repo, a remote `backends.ollama.host`, `passEnv` for opencode/Cursor, rule files outside the repo, and anything that loosens the agent sandbox. levi shows the exact value once and asks; the answer is stored as a hash in `~/.config/levi/trust.json`, so a changed value asks again. Without a terminal, such a setting is replaced by your own value or the default unless you pass `--trust-repo-config`. Commands levi detects itself (`npm test`, `go test ./...`, …) need no approval.

This is what makes it reasonably safe to run levi on a repository you did not write: a pull request cannot change what your machine runs.

## Choosing a backend

levi picks an agent per task: your strongest one for fixes, reviews, the threat model and plans, and a local or cheaper one for verification, dependency checks and tests. The blind review runs on a different backend from the fix when you have two. When a backend hits a rate limit or is not signed in, levi falls back to the next one and says so. For fixes it also picks a light or strong model per finding ([A model per finding](docs/backends.md#a-model-per-finding)); `agents.routing: off` switches that off. `levi doctor` shows which agent and model each role gets, and where the code goes.

| backend | where your code goes | paid through |
|---|---|---|
| `claude-code` | Anthropic's API | your Claude plan, or the key that CLI uses |
| `codex` | OpenAI's API | your ChatGPT plan, or the key that CLI uses |
| `opencode` | the provider of the model you pick; nowhere with an `ollama/…` model | that provider |
| `cursor` | Cursor's servers | your Cursor account |
| `grok` | xAI's API | your Grok plan, or your xAI key |
| `antigravity` | Google | your Antigravity plan, or your Gemini API key |
| `anthropic-api` | Anthropic's API | per token, on your Console organisation |
| `ollama` | stays on the machine | free (your hardware) |

`-b <name>` forces one backend for a single command, and `agents: { roles: { verify: ollama, fix: codex } }` in your own config pins a role. Cursor, Grok and Antigravity are used only when you choose them with `-b cursor`, `-b grok` or `-b antigravity`, or add them to `backends.order`. The Cursor desktop app is now called Grok Build; `cursor` here is still `cursor-agent`, and `grok` is the new tool ([details](docs/backends.md#grok)).

The safety properties are the same on every backend: deterministic gates decide, and agents only propose. A weaker model just gets more patches rejected.

Models, sandboxes, the fallback rules, and three ways to use levi with Claude: [Choosing a backend](docs/backends.md).

### Telemetry

**Anonymous telemetry.** When a Tariff server is configured, each command checks that it is up and reports to it: levi's version, the command name, OS, CPU architecture, Node version and a random hash made new at each start (it tells runs apart, but cannot link them to each other or to you). No user, machine or project ids, paths, code or findings. Turn it off with `LEVI_TELEMETRY=0`, `DO_NOT_TRACK=1` or `knowledge.tariff.telemetry: false` in `~/.config/levi/config.yaml`. An unreachable Tariff never stops a command.

## In your editor and before every commit

```bash
levi editor         # teach Claude Code, Codex, opencode or Cursor to run levi for you
levi hook install   # check for secrets and new packages before every commit, on this computer
```

After `levi editor`, ask your agent "is this safe to ship?" or "check and fix this with levi". It asks you before it carries out a plan or opens a pull request, but **that is not a lock**: an agent with a shell can approve a plan without asking you, so do not allow `levi *` as a whole. You pay for two agents: yours, and the ones levi starts.

The skill, the steps of `levi next`, approvals and the commit hook: [In your editor and before every commit](docs/coding-agents.md).

## In GitHub Actions

```bash
levi ci init --source <owner/name>   # writes .github/workflows/levi.yml, after showing it
```

The repository holding levi must be public. **The pull request check** runs no agent, needs no secret and has a read-only token, so it is safe for pull requests from forks: `levi scan --since <base>` fails only on findings the branch added, and `levi deps diff <base> --no-agent` gates new and changed packages. `--code-scanning` fills GitHub's Security tab on every push to main; `--weekly` adds a run in which an agent fixes and opens a draft PR; `--daily` looks for malware among the packages you use; `--harden-runner` records which addresses each job contacts.

The workflows and all their options: [GitHub Actions](docs/github-actions.md).

## Legacy projects

`levi scan --baseline` records today's findings as known debt, so later scans fail only on new ones. Every scan also flags runtimes and frameworks that no longer get security fixes (this asks endoflife.date, sending only the product name), and `levi upgrade <target>` moves them to a supported version on a branch of its own. Outdated dependencies and monorepos are covered too.

Which files and ecosystems, and how an upgrade is checked: [Legacy projects](docs/legacy.md).

## Security context: `levi context`

`levi init` and `levi secure --apply` write `.levi/SECURITY_CONTEXT.md`; `levi context` refreshes it. It is built from `project.yaml`, the threat model and the ledger, without an agent:

- what the system is: exposure, data, authentication, where it runs, stack, ASVS target;
- entry points by trust boundary, with a Mermaid data-flow diagram (also in `threat-model.md`);
- the open threats, and the rules for changing this code: your threat model's mitigations, plus a rule for each ASVS chapter in play (parameterised queries, object-level authorization, …);
- how to check a change (`levi scan`, `levi deps check`), and the open findings by severity.

```bash
levi context                   # asks before adding a section to AGENTS.md / CLAUDE.md
levi context --agents-md       # add or update it without asking (--no-agents-md: never)
levi context --security-md     # a SECURITY.md disclosure-policy draft, if there is none
levi context --sbom            # CycloneDX SBOM at .levi/sbom.cdx.json (trivy)
```

The section in `AGENTS.md` / `CLAUDE.md` sits between `<!-- levi:security-context:start -->` and `<!-- levi:security-context:end -->` and is replaced in place on each run, so Claude Code, Codex, Cursor and the rest follow the project's security rules when they change code. Coding agents read that file as instructions, and parts of the threat model were drafted by an agent from repository text, so the section is built from structured fields only, flattened to plain text with markup removed, and capped in length.

## Earlier security testing and CI/CD

`levi context add` reads earlier pentest, bug bounty, agentic-testing and audit reports — and design documents, policies, runbooks — as untrusted data, and gives their findings and facts to the agents. `init` reads your pipeline files (GitHub Actions, GitLab CI, CircleCI and others) and reports which security tooling already runs and which categories nothing covers. `levi scan` records risky pipeline patterns as findings (`ci.*`), checks package-manager protections and reproducible installs, looks at what the repo makes coding agents load — skills, MCP servers, hooks, instruction files — at AI model files that can run code (`model.*`) and at common mistakes in web apps (`app.*`). `levi ci review` has an agent follow secrets and outside input through the pipelines.

Rule tables, approvals by content and the details: [Earlier security testing and CI/CD](docs/earlier-testing-and-ci.md).

## Debugging: watching levi and the agent

Every command writes an event log of the run to `.levi/.work/logs/<run>.jsonl` (git-ignored): every agent call with its prompts, answers, tool calls, tokens and cost, and every program levi ran. `levi logs` reads it, replays a run or follows a live one; `levi --debug` (or `--debug-full`) watches the run in the terminal. Secret formats are masked before anything is written or printed.

The events, the output and the commands: [Debugging](docs/debugging.md).

## How a fix gets committed

Each finding goes to the fix agent inside a git worktree, and a patch is committed only if it passes every gate: **scope** (only the finding's files and tests), **rescan** (the finding gone, nothing new at medium or above; if the scanner cannot run, the patch is rejected), a **regression test** written by a separate test-writer agent that must fail without the patch and pass with it, the **test suite**, and a **blind review** by a second agent that sees only the diff, on another backend when one is available. A rejected patch is discarded and the reason goes back to the agent.

The gates in detail, and the regression-test checks: [How a fix gets committed](docs/fix-gates.md).

## The dependency gate

Each candidate version is checked against every source in parallel: OSV, GitHub advisories, Socket.dev, deps.dev, the registry itself (publish time, new install scripts, publisher changes), the package's own files and signatures, upkeep, and the name. The rules decide **block**, **hold**, **review** or **allow** in order; only "review" goes to an agent, which can make a verdict stricter but never looser. After an update is applied, the lockfile diff goes through the same gate, and anything not allowed is reverted. An agent can also read npm, PyPI and Cargo packages before you adopt them.

The full gate, `levi deps install`, `levi deps diff`, `levi dependabot`, incidents, watch and SBOM signing: [The dependency gate](docs/dependency-gate.md).

## OWASP mapping

Findings are mapped from CWE and rule tags to **OWASP Top 10:2025** (2021 labels such as `A03:2021-Injection` are remapped to their 2025 category) and to **ASVS 5.0 chapters** (V1–V17). The mapping stops at chapter level on purpose: levi does not invent ASVS requirement IDs. Threats in the threat model carry the same tags, so reports show which categories have open findings.

## Rules

`scanners.rules` defaults to `["builtin", "p/default", "opengrep-rules", "semgrep-rules", "trailofbits-rules"]`:

- `builtin` is [levi's own rules](rules/), for JavaScript, TypeScript and Python, with a few for PHP, and they also read the scripts in PHP files: injection (SQL, shell, eval, NoSQL, LDAP, XPath, templates), cross-site scripting, path traversal, requests and redirects to an address that the user chose, unsafe deserialisation, XML entities, prototype pollution, mass assignment and uploads; unsafe settings for login cookies, CORS, JWTs, TLS and password hashing; mistakes in Django, FastAPI, Express, Next.js and React; and passwords, keys and stack traces that leak. They work offline with opengrep and semgrep. [Rule coverage](docs/rule-coverage.md) lists what they and the other scanners find of each OWASP cheat sheet, and what no rule can find.
- `p/default` is the Semgrep registry pack. levi downloads it from semgrep.dev, sends nothing about your project, and takes a new copy at most once a week. A fix is checked with the copy of the project's last full scan. Without a copy and without a connection, the scan says that it was missed.
- `opengrep-rules` are the security rules of [opengrep/opengrep-rules](https://github.com/opengrep/opengrep-rules) (LGPL 2.1 with the Commons Clause). Only when you ask: `levi setup opengrep-rules`.
- `semgrep-rules` are the security rules of [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules), only when you ask: `levi setup --semgrep-rules`. Semgrep's licence allows internal business use only.
- `trailofbits-rules` are the 117 security rules of [trailofbits/semgrep-rules](https://github.com/trailofbits/semgrep-rules) (AGPL 3.0), for Go, Python machine learning, Ruby, Terraform, Nomad, Ansible, GitHub Actions and commands in scripts. Rules that read any text skip documentation, which is full of example commands. Only when you ask: `levi setup trailofbits-rules`.

levi ships none of the last three: you download them, at a pinned commit, into `~/.local/share/levi/rules/`. A pack that is not there is left out, and its earlier findings stay open. `p/default` is mostly under Semgrep's licence, too; to do without it, set `scanners.rules` to `["builtin"]`.

When several packs report the same thing on a line, the pack named first keeps the finding, so installing another one does not undo your suppressions.

Code scanning skips the `docs/` folder at the top of the project: examples in a manual are not the app. Secrets in it are still found. To scan its code as well, set `scanners.exclude` without `"/docs"` (default: `["node_modules", "vendor", "dist", ".levi", "/docs"]`).

Each pack runs separately, so a pack your scanner version cannot parse is reported as `sast (partly)` and does not silently zero out the others. Pin versioned packs or local paths so scans and rescans agree.

## Security design

levi reads untrusted code, scanner output, package metadata and READMEs, and passes them to an LLM. Assume all of it may contain prompt injection:

- **`.gitignore` is honoured everywhere** ([see below](#gitignore-is-a-boundary)): levi's tools never list, read, search or write ignored files or `.git`, and scanner findings in ignored files are dropped.
- Untrusted text is wrapped in `<untrusted id=…>` blocks whose id is a content hash, so the text cannot close its own block. Agents are told the content is data.
- **levi's tools are scoped per role.** Only the fix agent can edit code, through `edit_file`, and the test agent can only write test files. Both are confined to the worktree with realpath checks. Verify, review, threat-model and deps agents are read-only. The deps agent cannot install anything: deterministic code applies updates with install scripts disabled (`--ignore-scripts`, `--no-scripts --no-plugins`, `--package-lock-only`).
- **The code index sees only what agents may see.** CodeGraph and Joern run without network, on a copy without ignored files and without their own settings files from the project. levi takes only places from their answers and reads each line from the project itself. If the sandbox does not work, they do not run.
- **Tests in a project without a test command** run in a sandbox without network or home directory, with the project read-only.
- **Exploits in a browser**, off until you set `browser.start`: the agent only writes steps, and levi carries them out. The app runs in a sandbox without your home directory and tokens, but with network, so connect it to test data only. The browser has an empty profile and reaches only that app.
- **Agent lockdown, off by default**: `agents.lockdown: true` takes away the agents' own tools. Without it they work only in a sandbox without ignored files or your home directory; see [Agent lockdown](#agent-lockdown).
- **Packages, skills and hooks an agent reads** are shown as a copy with changed file names in a folder of its own, outside the project. The agent must return a code from the index of that folder, so an answer given without opening it counts as failed, and failed is a hold.
- **Findings and reports stay out of git** unless you share them. `.levi/private/` ignores itself, so it does not depend on a `.gitignore` the repository wrote, and levi refuses to write there through a symlink. A changed setting moves and publishes nothing.
- **Downloaded scanner rules** are kept in your own data folder, never in `.levi/`, where a repository could put an empty pack to hide its findings.
- **Subprocesses** run with no shell, with timeouts, output caps and a stripped environment.
- **An agent that drives levi** gets its next step from `levi next`, which contains no text from the project and no branch name that a shell could read as a command. Approvals name one plan or one commit. A stopped run is only continued with a plan that levi wrote on this machine.
- **Deterministic gates have the last word.** An agent can downgrade a verdict, never upgrade a block, and every patch is rescanned, tested and blind-reviewed.
- **Secrets.** gitleaks runs with `--redact`, and secret findings never keep snippets or put secret text into fingerprints. `--history` findings record the path and commit only: not the value, and not the author. A committed fix for a secret includes a reminder to rotate it.

### Agent lockdown

Claude Code, Codex, opencode and Cursor come with their own tools: files, a shell, the web. By default they keep them, next to levi's, but only inside the [sandbox](#agent-sandbox). To take them away, in `~/.config/levi/config.yaml`:

```yaml
agents:
  lockdown: true
```

| | off (default) | on |
|---|---|---|
| The agent's own tools | on, under your own permission rules for that program. Anything it would ask you is refused | off: only levi's tools for the role |
| The project | a copy without ignored files and `.git`; for roles that edit, levi's worktree with those hidden | through levi's tools, without ignored files and `.git` |
| `~/.ssh`, `~/.aws`, the rest of your home directory | not there | not there |
| Without a working sandbox (macOS, no bubblewrap, `mode: off`) | locked down after all | levi's tools only |

**What an agent with a shell can still read:** its own program's login and settings, because the program needs them. levi takes out the keys of your MCP servers, old copies of the settings, and earlier conversations, with these exceptions: opencode keeps conversations and logins in one database, and Claude Code keeps the logins of MCP servers you connected next to its own. A committed `.env`, or one that git does not ignore, counts as part of the project. The network is open, so what an agent can read it can send away. Turn the lockdown on for code you do not trust.

The same in both: your other MCP servers (mail, bank, tickets) are not connected, the repository's own agent settings and hooks are ignored, roles that only read cannot change the project, and the gates check every patch.

Always locked down, whatever you set: the agents that read packages, skills and hooks from others, repositories that levi cloned itself, and the Grok and Antigravity backends. A repository can turn the lockdown on, but your own setting wins.

### Agent sandbox

Claude Code, Codex, Cursor, Grok, Antigravity and opencode are programs with access to your whole account, even when levi asks them only to read. With [bubblewrap](https://github.com/containers/bubblewrap) installed (`apt install bubblewrap`), levi starts them in a sandbox that contains:

- the operating system and the agent's own program, read-only;
- the agent's own settings and login (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.grok`, opencode's directories; of Antigravity only the login file), writable, because it renews its login there;
- the working directory: empty for Claude Code, Codex, Grok, Antigravity and opencode, which reach the project only through levi's tools, read-only for Cursor, and writable for its `fix` role. Without the lockdown all of them see the project, without ignored files: read-only, or writable for roles that edit.

The rest of your home directory (`~/.ssh`, `~/.aws`, other projects) and sockets such as Docker's are not there. levi's own tools run outside, behind one socket.

In `~/.config/levi/config.yaml`:

```yaml
agents:
  sandbox:
    mode: auto      # auto: use it when possible, else warn; require: no sandbox, no agent; off
    allowRead: []   # extra paths, e.g. a login helper your agent calls
```

`levi doctor` shows whether it works. A repository can set `require`, but not `off` or `allowRead`, without your approval. The Anthropic API and Ollama backends have no program to lock up: they only have levi's tools.

**What it does not stop.** The network is open, because the agent must reach its model, so an agent can still send away what it is shown. It can read and change its own login and settings. macOS has no sandbox yet.

### .gitignore is a boundary

Ignored files are where local secrets live (`.env`, `*.local`, credentials, notes) and where noise lives (build output, dependencies). levi never shows them to an AI agent. git's own rules decide: nested `.gitignore` files, `.git/info/exclude` and your global excludes file all apply. Tracked files are part of the repo even when they match a pattern, exactly as git treats them.

| where | what happens to ignored files and `.git/` |
|---|---|
| `read_file`, `list_files`, `search_code` | refused or not listed: an error says the path is excluded by `.gitignore` |
| `edit_file`, `write_test_file` | writing into an ignored path is refused |
| stack detection (`init`), threat-model prompt | built from tracked and untracked-but-not-ignored files only (`git ls-files -co --exclude-standard`) |
| scanners | gitleaks and trivy get a copy without ignored files; opengrep, semgrep and osv-scanner read `.gitignore` themselves; levi's own checks list files with git. Findings in ignored files are also dropped before the ledger, so their snippets never reach a prompt or report. The exception is `scan --history`: a file that was once committed is reported by path and commit, without its content, even if it is ignored now. `scanners.respectGitignore: false` keeps them (your ledger only; agents still can't open the files) |
| `fix` / `deps` worktrees | checked out from `HEAD`, so ignored files are not there at all |
| Claude Code, Codex and opencode backends | with the lockdown, levi's tools are the only way in. Without it their own tools run in the sandbox, where ignored files are not there |
| Grok and Antigravity backends | their own tools are always switched off |
| Anthropic API / Ollama backends | only levi's tools exist |
| Cursor backend | read-only roles run in a copy with only non-ignored regular files (no symlinks). Its own tools could still read outside that copy; levi's agent sandbox does not let them. Without it (macOS, no bubblewrap) this is not a hard wall |

**Dependency folders nobody ignored.** Untracked files in `node_modules`, `bower_components`, `.venv`, `venv`, `__pycache__`, `.tox`, `.terraform` and `.next` count as ignored for listing and scanning, at any depth (`apps/web/node_modules` too). `levi init` names the folders that are missing from `.gitignore`; at a terminal, unless in auto mode, it offers to add them. Files you committed there are part of the repo: only the code scanner skips them, through `scanners.exclude`.

In a folder that is not a repository but holds some (`~/projects`), each repository's own rules apply to its files, for agents and scanners alike. With no repository at all, `.gitignore` is not applied; levi then skips well-known dependency directories, and stack detection also skips build directories. Agents are always confined to the project directory.

## Limitations

The ones to know before you rely on levi:

- **A scan without findings is not proof that the code is sound.** Agents that read your code miss bugs, and two runs can find different ones. This part was tested with stand-in agents only, not yet with a real model.
- **Claude Code is the best-tested backend.** Codex, Grok and Antigravity were tested with the real programs but a scripted model, not yet with a login; Cursor is experimental and was not checked in a signed-in run.
- **The agent sandbox needs Linux and bubblewrap.** macOS has none yet. The network stays open inside it, so an agent can still send away what it is shown.
- **The supply-chain agents** were tried on small test sets written for levi. Real attacks are better hidden.
- **CI/CD rules** are line-based pattern checks and miss indirect cases. zizmor is the deeper option for GitHub Actions.
- **Some dependency updates are held without bubblewrap**: every Poetry update, and uv updates that have to build a package.

All known gaps, and what was and was not tested: [Limitations](docs/limitations.md).

## Evals: real CVEs, graded against the real fix

`evals/` holds published vulnerabilities in open-source libraries, at least one for each of eight languages. levi has to find it and patch it, and the patch is graded with a hidden exploit test and against the maintainers' own fix. So far the scanners detect none of the first eight cases, so the fixes start from the published advisory. Claude Code fixed all five cases tried so far. The cases, results and how to run them: [EVALS.md](EVALS.md).

## Develop

`pnpm run check` runs the linter, the type checks, the tests and the build, as CI does. Setup, releases and dependency rules: [CONTRIBUTING.md](CONTRIBUTING.md).
