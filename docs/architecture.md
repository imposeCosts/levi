# Architecture

Part of the [levi README](../README.md).

levi is a deterministic pipeline that calls an LLM only at specific steps. Scanners, gates, git and package managers are plain code. Agents do the work that needs judgement: drafting the threat model, verifying findings, writing patches, writing regression tests for them, reviewing them blind, and weighing borderline dependency evidence. Agent output is always checked by code before anything is committed.

```
                         ┌──────────────────────── levi CLI (src/cli.ts) ────────────────────────┐
                         │  doctor setup init secure scan fix deps/deps check report logs mcp      │
                         └────┬───────┬──────┬──────┬──────────┬──────────────────────┬────────────┘
                              │       │      │      │          │                      │
             detect/stack ◄───┘       │      │      │          │                      │
                                      ▼      ▼      ▼          ▼                      ▼
                       agents/backend.ts  scanners/run.ts   deps/*              mcp/server.ts
                      (pick a backend)    opengrep|semgrep   candidates          (stdio MCP, one
                     ┌──────┴───────┐     gitleaks           evidence ◄ sources   role per process)
                     │ claude-code  │     osv-scanner        gate                       │
                     │ codex        │──►  trivy, zizmor      apply                      │
                     │ opencode     │     └► normalize.ts    lockfile diff              │
                     │ cursor       │        (SARIF/JSON →        │                     │
                     │ anthropic-api│         Finding + OWASP)    │                     │
                     │ ollama       │            │                │                     │
                     └──────┬───────┘            │                │                     │
                            │                    │                │                     │
                            ▼                    ▼                ▼                     │
                     tools/registry.ts ◄─────────────────────────────────────────────────┘
                     (one tool set, scoped per role; served via MCP to CLI agents,
                      called in-process for API/Ollama)
                            │
                            ▼
              triage/ledger.ts ──► config/state.ts ──► .levi/  (committed project state)
              git/worktree.ts  ──► branch, commits, patches, draft PR
              report/*         ──► .levi/private/reports/*.md
```

## Modules

| path | role |
|---|---|
| `src/cli.ts` | commander entry point: global `-C/--cwd` and `-v`, one subcommand per file in `src/commands/` |
| `src/commands/` | orchestration for `doctor`, `setup`, `init`, `secure`, `scan`, `fix`, `deps`, `dependabot`, `upgrade`, `go`, `pr`, `undo`, `status`, `next`, `hook`, `editor`, `ci-init`, `context`, `report`, `logs`; `autopilot.ts` is `secure --apply` |
| `src/agents/router.ts` | which backend runs each role: tiers, per-role pins, light models, spread votes, review on another backend, fallback on rate limits |
| `src/config/user.ts` | your own config (`~/.config/levi`), merging it with the repository's, and approval of repository settings that run commands |
| `src/fix/scope.ts` | what a fix (or an upgrade) may change |
| `src/ci/github-output.ts` | findings as SARIF, and the marks and summary GitHub Actions shows |
| `src/ci/fixers.ts` | deterministic GitHub Actions fixes: SHA pinning, default permissions, `persist-credentials: false` |
| `src/context/pack.ts` | `SECURITY_CONTEXT.md`, the AGENTS.md / CLAUDE.md section, the data-flow diagram, SECURITY.md, SBOM |
| `src/detect/eol.ts`, `src/detect/workspaces.ts` | end-of-life runtimes and frameworks (endoflife.date); monorepo workspaces and their test commands |
| `src/plan/plan.ts` | `secure`'s remediation plan: the digest the plan agent sees, its JSON schema, reference checking, levi-written commands, Markdown |
| `src/setup/tools.ts` | `levi setup`: picks each scanner's newest stable GitHub release that is past the cooldown, verifies SHA-256 (and cosign where published), installs under `~/.local/share/levi/tools` |
| `src/config/schema.ts` | zod schemas for everything on disk: config, dependency policy, project facts, threat model, findings ledger, suppressions |
| `src/config/state.ts` | reads and writes `.levi/` (YAML for human-edited files, sorted JSON for the ledger) |
| `src/detect/stack.ts` | reads manifests only (never runs repo code) to find languages, ecosystems, frameworks, CI, containers, IaC, entry points, test command and CODEOWNERS |
| `src/detect/cicd.ts` | CI/CD security review: which pipelines exist, which security tools they run, which categories nothing covers, and line-level findings for risky pipeline patterns |
| `src/detect/install-checks.ts` | lockfiles, frozen installs, hashes, package indexes and image digests |
| `src/detect/app-checks.ts` | common mistakes in web apps: open Supabase and Firebase rules, keys in the browser, routes without a login check |
| `src/detect/model-files.ts` | AI model files that can run code when loaded |
| `src/detect/approvals.ts` | approved skills, MCP servers and hooks |
| `src/deps/yara.ts` | known malware in the files of a package, with YARA-X |
| `src/deps/malware.ts`, `src/deps/names.ts`, `src/util/flat-view.ts` | an agent reads a package; names that look like a popular one; the renamed copy the agent sees |
| `src/browser/`, `src/triage/browser.ts` | starts the app in the sandbox, drives Chrome over its DevTools protocol, and compares exploit and normal use |
| `src/deps/osv.ts`, `src/triage/reachability.ts` | OSV advisories for `incident` and `watch`; does your code reach a vulnerability? |
| `src/detect/publish-checks.ts`, `src/detect/advice.ts` | registry tokens stored in CI; tools to use for what levi does not do |
| `src/scanners/image.ts`, `src/scanners/github.ts`, `src/scanners/gitlab.ts`, `src/scanners/releases.ts` | built images and who built them; reviews, access and stored tokens on GitHub and GitLab; releases you did not make |
| `src/agents/sandbox.ts` | runs the agent CLIs in bubblewrap, with levi's MCP server outside behind a socket |
| `src/deps/verify.ts`, `src/deps/health.ts`, `src/deps/licenses.ts` | package signatures and attestations; upkeep; licence rules |
| `src/deps/sbom.ts`, `src/deps/sbom-sign.ts`, `src/deps/inventory.ts` | reads, compares and signs SBOMs; every package the lockfiles name |
| `src/deps/more-locks.ts`, `src/deps/ranges.ts`, `src/deps/manifests.ts` | more lockfile formats; version ranges; manifests that changed without their lockfile |
| `src/deps/usage.ts`, `src/deps/build-lock.ts` | is a vulnerable package used?; uv and Poetry updates in a sandbox when they may build packages |
| `src/agents/acp/` | talks to agents over the Agent Client Protocol: `client.ts` runs one task, `events.ts` turns updates into levi's events, `claude.ts` is Claude Code through its adapter, `opencode.ts` is `opencode acp`, `first.ts` uses the command line when ACP cannot start |
| `src/agents/difficulty.ts`, `src/agents/outcomes.ts` | how hard a finding is; what each attempt came to |
| `src/detect/home-packages.ts` | `levi doctor --package-settings` |
| `src/deps/dependabot.ts`, `src/deps/fleet.ts` | reads Dependabot's alerts and pull requests; works through them, one branch per repository |
| `src/git/clones.ts`, `src/agents/project-box.ts`, `src/util/pool.ts` | clones of repositories you do not have here; their code in a sandbox; how many agents and test runs at once |
| `src/fix/run-tests.ts` | installs what the lockfile names, runs the test suite, and puts back files the tests change |
| `src/knowledge/kev.ts` | CISA's list of known-exploited vulnerabilities |
| `src/knowledge/cve-mcp.ts` | optional client for cve-mcp-server: live CVE triage, exploits and advisories |
| `src/reports/ingest.ts` | earlier security reports → structured findings: SARIF and CSV exports parsed directly, PDF / Markdown / HTML / text read by an agent as untrusted data |
| `src/scanners/run.ts` | runs each scanner (version-aware flags, one SAST run per rule pack) and records which ran cleanly; `rescanFiles` / `rescanDependencies` re-check a fix |
| `src/scanners/normalize.ts` | SARIF / osv-scanner JSON → `Finding`; stable snippet-based fingerprints; secret redaction; severity normalisation; dedupe |
| `src/owasp/mapping.ts` | CWE and rule tags → Top 10:2025 + ASVS 5.0 chapters, with the 2021→2025 remap |
| `src/index/` | the code index for agents: structure search with opengrep, CodeGraph, and optionally Joern, in a sandbox without network |
| `src/triage/ledger.ts` | merges scans into the ledger: lifecycle, exposure-aware severity, SLA due dates, suppressions, owner hints |
| `src/commands/triage.ts` | `levi triage`: findings of other tools, placed in this code, merged and verified |
| `src/context/security-history.ts` | past security fixes (git log) and published advisories (`gh`), for the threat model |
| `src/fix/attack.ts` | another agent attacks a patch with tests; levi runs them |
| `src/triage/cvss.ts`, `src/util/cvss.ts` | the CVSS 3.1 of a finding: base from advisory, verifier or CWE; environment from profile and threat model; the arithmetic |
| `src/triage/verify.ts` | agents that try to disprove a finding: votes, what a "no" must show, and the rating that follows from what an attack needs |
| `src/agents/` | the eight backends behind one `Backend` interface, the prompts per role, and output parsing (tags, fields, JSON) |
| `src/tools/registry.ts` | every tool an agent can call, with zod-validated input and the roles allowed to use it |
| `src/mcp/server.ts` | serves one role's tools over stdio MCP, for the `claude -p`, `codex exec`, `opencode run`, `grok`, `agy` and `cursor-agent` backends, over ACP or not |
| `src/deps/` | `candidates` (what to update), `outdated` (registry lookups for PyPI, crates.io, RubyGems, Packagist), `sources` (OSV, GHSA, Socket, deps.dev, registries), `evidence` (parallel, cached collection), `gate` (rules), `apply` (per-package-manager updates, no scripts), `lockfile` (parsers and diff), `ecosystems` (purl and naming) |
| `src/testgen/` | the regression-test sub-module: `paths` (what counts as a test file, per ecosystem; spotting load/compile failures), `run` (per-file or whole-suite test command), `writer` (runs the test agent, enforces test-only writes, proves fail-before / pass-after) |
| `src/git/pr.ts` | the short pull request description |
| `src/git/worktree.ts` | isolated worktrees, diffs, commits, patch export, push + `gh pr create --draft` |
| `src/report/plain.ts` | results in plain words, for `levi go` |
| `src/report/` | Markdown for the threat model and for run / ledger reports |
| `src/util/` | hardened `run()` (no shell, stripped env, timeouts), path confinement, untrusted-content wrapping, logging, the event log (`events.ts`) and its terminal view (`event-print.ts`) |
| `src/scanners/rules.ts` | where the rules come from: the built-in pack, copies of registry packs, and packs the user downloaded |
| `rules/` | the built-in opengrep/semgrep rules; examples for them are in `test/fixtures/rules/` |
| `skills/` | the Opengrep skill for agents, a copy of opengrep/skills |
| `evals/` | the eval suite: real CVEs per language, fixed by levi and graded against the upstream fix ([EVALS.md](../EVALS.md)) |

## Agent roles and tools

Each run starts the agent with one role. The role decides which tools exist for it at all; this is enforced in the tool registry, not left to the prompt.

| tool | threat-model | verify | fix | test | review | deps | plan | supply chain |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `read_file`, `list_files`, `search_code` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `search_structure`; `callers`, `impact`, `trace_dataflow` where [installed](optional-tools.md#the-code-index) | ✓ | ✓ | ✓ | | ✓ | | ✓ | `reachability` |
| `detect_stack` | ✓ | | | | | | | |
| `edit_file` (worktree only) | | | ✓ | | | | | |
| `rescan`, `run_tests` (configured command only) | | | ✓ | | | | | |
| `write_test_file` (test paths only) | | | | ✓ | | | | |
| `run_test_files` | | | | ✓ | | | | |
| `package_evidence`, `package_diff` | | | | | | ✓ | | |

Four roles guard the supply chain (the last column). None can write, run a command or open a web page:

| role | asks | used by |
|---|---|---|
| `malware` | does this package do harm? | the [dependency gate](dependency-gate.md#an-agent-reads-new-packages) |
| `tooling` | what does this skill, hook or MCP server really do? | `levi tooling approve` |
| `reachability` | does your code reach this vulnerability? | `levi scan` |
| `pipeline` | can an outsider get at secrets or a release through CI? | `levi ci review` |

The `hunt` role reads your own code and looks for vulnerabilities during `levi scan`. It has the reading tools and the knowledge lookups of `verify`, and levi's tools cannot write or run anything. Without `agents.lockdown` the agent program's own shell can.

The `attack` role looks for a way around a patch. It has the reading and structure tools, and `write_test_file` and `run_test_files` like `test`. levi runs its two tests and throws them away (`src/fix/attack.ts`).

The `browser` role writes the steps that show a vulnerability in a browser. It has only the reading and structure tools; `src/browser/` carries the steps out and decides what was seen.

Every tool resolves paths inside the project (symlinks included) and **refuses anything inside `.git` or excluded by `.gitignore`**. Writes also refuse any symlink on the way to the file, since a committed link can point outside the project; see [.gitignore is a boundary](../README.md#gitignore-is-a-boundary). Claude Code runs with **no built-in tools** (`--tools ""`), so it reads, searches and edits only through these. It also runs with `--setting-sources user`, so a repo's own `.claude/settings.json` (whose hooks run shell commands) is never loaded. The repo's `CLAUDE.md` is still read as context, so treat it like any other repo text. Codex, opencode and Grok have their own tools switched off too, and work in an empty directory. Cursor keeps its own. The test role has no built-in write tool on any of these: it writes only through `write_test_file`, which refuses any path that isn't a test file. Afterwards levi still discards anything it finds outside test paths.

Every role's system prompt ends with a **run context** (`src/agents/context.ts`):
- today's date, to the day, so the prompt stays the same all day and prompt caching still works;
- the platform;
- where the agent works, by name only and never an absolute path: the project, the branch and the base commit. The test writer is told that HEAD holds the unpatched code;
- the detected stack: languages, frameworks, package managers, and runtime versions declared in `package.json` `engines`, `go.mod`, `requires-python` and similar files that git does not ignore;
- the test command, for fix, test and attack only;
- the backend's turn budget;
- short notes on how its tools behave.

The blind reviewer gets no project facts. Values that come from the repository are cut to a short plain string (no newlines, quotes or backticks) before they reach the prompt.

## Backends

The table shows the limits with `agents.lockdown: true`. By default it is off (`src/agents/lockdown.ts`): `claude-code`, `codex`, `opencode` and `cursor` then keep their own tools, and the first three work in the project directory instead of an empty one.

| backend | how it runs | how tools reach it |
|---|---|---|
| `claude-code` | `claude -p --output-format json --tools ""` (no built-in tools) with an appended system prompt, `--max-turns` and an allow-list of the role's MCP tools | `levi mcp --role <role> --all` via `--mcp-config --strict-mcp-config`: every read, search and edit |
| `codex` | over ACP through `codex-acp`; backup `codex exec --json --ephemeral`. Both with its own tools (`features.*`), web search and your MCP servers switched off, `read-only`, in an empty directory | the same MCP server, passed as Codex configuration |
| `grok` | over ACP (`grok agent stdio`); backup `grok -p`. Both with a temporary home, an agent profile without built-in tools, and deny rules | the same MCP server, in that home's `config.toml` |
| `antigravity` | over ACP (`agy acp`); backup print mode (`agy --input-format stream-json`). Both with a temporary home, an agent profile without built-in tools, and deny rules | the same MCP server, in that home's `mcp_config.json` |
| `opencode` | `opencode run --standalone --format json --agent levi`, with a config passed inline (`OPENCODE_CONFIG_CONTENT`) and project config disabled: one agent whose permission rules deny every tool except the role's `levi_*` tools | `levi mcp --role <role> --all` as the only MCP server (`mcp.use` policies switch off the servers in your own opencode config) |
| `cursor` | `cursor-agent -p --output-format stream-json --trust`, `--mode ask` for read-only roles, never `--force` or `--approve-mcps`; runs in a copy with only non-ignored files (except `fix`, which runs in the worktree) | the same MCP server via a `.cursor/mcp.json` that levi puts in place for the run, approved for that workspace only (`cursor-agent mcp enable levi`) |
| `anthropic-api` | `@anthropic-ai/sdk` tool runner: `claude-opus-5-5`, adaptive thinking, `effort`, cached system prompt, server-side refusal fallback | in-process tool calls |
| `ollama` | a manual tool-call loop against a local model | in-process tool calls |

## Data flow per command

- **init**: choose the mode (agent then interview, auto, or interview only) → detect stack → CI/CD security check → earlier security reports (asked for, then parsed or extracted) → threat-model agent reads the code, the CI/CD summary and the earlier findings, and returns schema-checked JSON (retried once if it fails validation) → interview fills in facts the code can't show (exposure, data, auth, deploy, ASVS level, test command) and lets you drop threats → `project.yaml`, `threat-model.yaml/.md`, default config and policy.
- **scan**: scanners (+ CI/CD rules) → normalize → dedupe → ledger merge. Dedupe never merges two lines from the same scanner: those are separate instances, however close. Reports from different scanners merge when they name the same file and weakness within 3 lines, keeping the most severe. A finding absent from this scan is marked fixed only if the scanner that produced it ran cleanly. Before the merge, unless `--no-verify` or `--no-hunt`, agents read your own code in batches, with the scanner findings as leads; code checks that each place they name exists, and what holds up joins the same ledger. This happens whether or not a scanner found anything or could run. Then verifier agents vote on each new code finding (`triage.verifiers` per finding, up to 25 findings per scan) and a noise policy (precision or recall) settles ties. A verifier that fails to run (backend down, rate limit, bad model name) casts no vote: if none answers, the finding stays unverified and is retried on the next scan, and "unsure" answers alone never close a finding. With no backend available this step is skipped with a warning. Then the report is written.
- **fix**: open findings ≥ `minSeverity` → worktree → per finding: baseline rescan → fix agent → scope / rescan / regression test (test agent) / full suite / blind review gates → commit or retry with feedback → patches, report, optional draft PR.
- **secure**: `init` if there is no `.levi/` yet → `scan` with verification → the dependency gate as a dry run → CI/CD check and earlier report findings → the plan agent groups everything into work items → levi checks the references, adds anything left out, writes the commands → plan Markdown + JSON. No code is changed.
- **dependabot**: alerts and pull requests → questions → per repository: one candidate per package and directory → gate → all on one branch → tests → only if they fail: each update alone, an agent for each that breaks → joined again → tests → report, optional PR.
- **deps**: osv-scanner (and optionally `outdated`) → one candidate per package and directory → evidence → gate → agent only for `review` → apply in a worktree → gate the lockfile diff → commit or revert → rescan, optional tests → patches, report, optional PR.
