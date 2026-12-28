# levi

[![ci](https://github.com/imposeCosts/levi/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imposeCosts/levi/actions/workflows/ci.yml)

Part of [imposeCosts](https://github.com/imposeCosts): impose costs on attackers. Named after Levi, the biblical tax collector.

A local security agent for one repository at a time. It:

- detects the stack, checks what your CI/CD already does for security, reads in earlier pentest / bug bounty / agentic testing reports, and drafts a threat model with you;
- runs real scanners (opengrep/semgrep, gitleaks, osv-scanner, trivy, zizmor) plus its own CI/CD pipeline checks;
- keeps a findings ledger with SLA dates and OWASP Top 10:2025 / ASVS 5.0 mapping;
- patches findings on a separate branch and verifies each patch before committing it, including a regression test written by a separate agent that must fail without the patch and pass with it;
- updates dependencies only after a supply-chain gate checks every new version;
- with `levi secure`, runs all of the above as one check and has an agent write a fix plan for you to review; `levi secure --apply` then carries the plan out on one branch, with a before/after report;
- leaves a security context behind for people and for coding agents (`.levi/SECURITY_CONTEXT.md`, an optional section in `AGENTS.md` / `CLAUDE.md`, an SBOM);
- handles legacy code: a baseline so old debt does not fail every scan, end-of-life runtimes and frameworks, gated major-version upgrades (`levi upgrade`), outdated checks for every ecosystem, and monorepos.

The LLM work runs through whichever agents you have: **Claude Code** (`claude -p`), **Codex** (`codex exec`), **opencode** (`opencode run`), **Cursor** (`cursor-agent -p`), the **Anthropic API**, or a local **Ollama** model. levi picks one per task: the strongest for fixes, reviews and planning, a cheaper or local one for verification and dependency checks, a different one for the review than for the fix, and another if one is rate-limited (`levi doctor` shows the choice). Every backend uses the same tools, through one MCP server (`levi mcp`) or in-process for API/Ollama.

```
secure = init ──► scan + verify ──► deps gate ──► CI/CD + earlier reports ──► plan agent ──► plan for you to review

init ──► scan ──► triage ──► fix ──► verify ──► branch / patches / draft PR
                                       │
deps ──► candidates ──► supply-chain gate ──► apply in worktree ──► lockfile diff gate ──► commit
```

## Architecture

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

### Modules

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
| `src/deps/malware.ts`, `src/deps/names.ts`, `src/util/flat-view.ts` | an agent reads a package; names that look like a popular one; the renamed copy the agent sees |
| `src/deps/osv.ts`, `src/triage/reachability.ts` | OSV advisories for `incident` and `watch`; does your code reach a vulnerability? |
| `src/detect/publish-checks.ts`, `src/detect/advice.ts` | registry tokens stored in CI; tools to use for what levi does not do |
| `src/scanners/image.ts`, `src/scanners/github.ts`, `src/scanners/gitlab.ts`, `src/scanners/releases.ts` | built images and who built them; reviews, access and stored tokens on GitHub and GitLab; releases you did not make |
| `src/agents/sandbox.ts` | runs the agent CLIs in bubblewrap, with levi's MCP server outside behind a socket |
| `src/deps/verify.ts`, `src/deps/health.ts`, `src/deps/licenses.ts` | package signatures and attestations; upkeep; licence rules |
| `src/deps/sbom.ts`, `src/deps/sbom-sign.ts`, `src/deps/inventory.ts` | reads, compares and signs SBOMs; every package the lockfiles name |
| `src/deps/more-locks.ts`, `src/deps/ranges.ts`, `src/deps/manifests.ts` | more lockfile formats; version ranges; manifests that changed without their lockfile |
| `src/deps/usage.ts`, `src/deps/build-lock.ts` | is a vulnerable package used?; uv and Poetry updates in a sandbox when they may build packages |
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
| `src/agents/` | the six backends behind one `Backend` interface, the prompts per role, and output parsing (tags, fields, JSON) |
| `src/tools/registry.ts` | every tool an agent can call, with zod-validated input and the roles allowed to use it |
| `src/mcp/server.ts` | serves one role's tools over stdio MCP, for the `claude -p`, `codex exec`, `opencode run` and `cursor-agent` backends |
| `src/deps/` | `candidates` (what to update), `outdated` (registry lookups for PyPI, crates.io, RubyGems, Packagist), `sources` (OSV, GHSA, Socket, deps.dev, registries), `evidence` (parallel, cached collection), `gate` (rules), `apply` (per-package-manager updates, no scripts), `lockfile` (parsers and diff), `ecosystems` (purl and naming) |
| `src/testgen/` | the regression-test sub-module: `paths` (what counts as a test file, per ecosystem; spotting load/compile failures), `run` (per-file or whole-suite test command), `writer` (runs the test agent, enforces test-only writes, proves fail-before / pass-after) |
| `src/git/pr.ts` | the short pull request description |
| `src/git/worktree.ts` | isolated worktrees, diffs, commits, patch export, push + `gh pr create --draft` |
| `src/report/plain.ts` | results in plain words, for `levi go` |
| `src/report/` | Markdown for the threat model and for run / ledger reports |
| `src/util/` | hardened `run()` (no shell, stripped env, timeouts), path confinement, untrusted-content wrapping, logging, the event log (`events.ts`) and its terminal view (`event-print.ts`) |
| `rules/` | the built-in opengrep/semgrep rule pack |
| `evals/` | the eval suite: real CVEs per language, fixed by levi and graded against the upstream fix ([EVALS.md](EVALS.md)) |

### Agent roles and tools

Each run starts the agent with one role. The role decides which tools exist for it at all; this is enforced in the tool registry, not left to the prompt.

| tool | threat-model | verify | fix | test | review | deps | plan | supply chain |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `read_file`, `list_files`, `search_code` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `search_structure`; `callers`, `impact`, `trace_dataflow` where [installed](#the-code-index) | ✓ | ✓ | ✓ | | ✓ | | ✓ | `reachability` |
| `detect_stack` | ✓ | | | | | | | |
| `edit_file` (worktree only) | | | ✓ | | | | | |
| `rescan`, `run_tests` (configured command only) | | | ✓ | | | | | |
| `write_test_file` (test paths only) | | | | ✓ | | | | |
| `run_test_files` | | | | ✓ | | | | |
| `package_evidence`, `package_diff` | | | | | | ✓ | | |

Four roles guard the supply chain (the last column). None can write, run a command or open a web page:

| role | asks | used by |
|---|---|---|
| `malware` | does this package do harm? | the [dependency gate](#an-agent-reads-new-packages) |
| `tooling` | what does this skill, hook or MCP server really do? | `levi tooling approve` |
| `reachability` | does your code reach this vulnerability? | `levi scan` |
| `pipeline` | can an outsider get at secrets or a release through CI? | `levi ci review` |

The `hunt` role reads your own code and looks for vulnerabilities during `levi scan`. It has the reading tools and the knowledge lookups of `verify`, and cannot write or run anything.

Every tool resolves paths inside the project (symlinks included) and **refuses anything inside `.git` or excluded by `.gitignore`**. Writes also refuse any symlink on the way to the file, since a committed link can point outside the project; see [.gitignore is a boundary](#gitignore-is-a-boundary). Claude Code runs with **no built-in tools** (`--tools ""`), so it reads, searches and edits only through these. It also runs with `--setting-sources user`, so a repo's own `.claude/settings.json` (whose hooks run shell commands) is never loaded. The repo's `CLAUDE.md` is still read as context, so treat it like any other repo text. With Codex, every role except fix runs in a `read-only` sandbox, and fix runs in `workspace-write`. The test role has no built-in write tool on any backend: it writes only through `write_test_file`, which refuses any path that isn't a test file. Afterwards levi still discards anything it finds outside test paths.

Every role's system prompt ends with a **run context** (`src/agents/context.ts`):
- today's date, to the day, so the prompt stays the same all day and prompt caching still works;
- the platform;
- where the agent works, by name only and never an absolute path: the project, the branch and the base commit. The test writer is told that HEAD holds the unpatched code;
- the detected stack: languages, frameworks, package managers, and runtime versions declared in `package.json` `engines`, `go.mod`, `requires-python` and similar files that git does not ignore;
- the test command, for fix and test only;
- the backend's turn budget;
- short notes on how its tools behave.

The blind reviewer gets no project facts. Values that come from the repository are cut to a short plain string (no newlines, quotes or backticks) before they reach the prompt.

### Backends

| backend | how it runs | how tools reach it |
|---|---|---|
| `claude-code` | `claude -p --output-format json --tools ""` (no built-in tools) with an appended system prompt, `--max-turns` and an allow-list of the role's MCP tools | `levi mcp --role <role> --all` via `--mcp-config --strict-mcp-config`: every read, search and edit |
| `codex` | `codex exec` with a sandbox mode and `--output-last-message` | the same MCP server via `-c mcp_servers.levi.*` |
| `opencode` | `opencode run --standalone --format json --agent levi`, with a config passed inline (`OPENCODE_CONFIG_CONTENT`) and project config disabled: one agent whose permission rules deny every tool except the role's `levi_*` tools | `levi mcp --role <role> --all` as the only MCP server (`mcp.use` policies switch off the servers in your own opencode config) |
| `cursor` | `cursor-agent -p --output-format stream-json --trust`, `--mode ask` for read-only roles, never `--force` or `--approve-mcps`; runs in a copy with only non-ignored files (except `fix`, which runs in the worktree) | the same MCP server via a `.cursor/mcp.json` that levi puts in place for the run, approved for that workspace only (`cursor-agent mcp enable levi`) |
| `anthropic-api` | `@anthropic-ai/sdk` tool runner: `claude-opus-5-5`, adaptive thinking, `effort`, cached system prompt, server-side refusal fallback | in-process tool calls |
| `ollama` | a manual tool-call loop against a local model | in-process tool calls |

### Data flow per command

- **init**: choose the mode (agent then interview, auto, or interview only) → detect stack → CI/CD security check → earlier security reports (asked for, then parsed or extracted) → threat-model agent reads the code, the CI/CD summary and the earlier findings, and returns schema-checked JSON (retried once if it fails validation) → interview fills in facts the code can't show (exposure, data, auth, deploy, ASVS level, test command) and lets you drop threats → `project.yaml`, `threat-model.yaml/.md`, default config and policy.
- **scan**: scanners (+ CI/CD rules) → normalize → dedupe → ledger merge. Dedupe never merges two lines from the same scanner: those are separate instances, however close. Reports from different scanners merge when they name the same file and weakness within 3 lines, keeping the most severe. A finding absent from this scan is marked fixed only if the scanner that produced it ran cleanly. Before the merge, unless `--no-verify` or `--no-hunt`, agents read your own code in batches, with the scanner findings as leads; code checks that each place they name exists, and what holds up joins the same ledger. This happens whether or not a scanner found anything or could run. Then verifier agents vote on each new code finding (`triage.verifiers` per finding, up to 25 findings per scan) and a noise policy (precision or recall) settles ties. A verifier that fails to run (backend down, rate limit, bad model name) casts no vote: if none answers, the finding stays unverified and is retried on the next scan, and "unsure" answers alone never close a finding. With no backend available this step is skipped with a warning. Then the report is written.
- **fix**: open findings ≥ `minSeverity` → worktree → per finding: baseline rescan → fix agent → scope / rescan / regression test (test agent) / full suite / blind review gates → commit or retry with feedback → patches, report, optional draft PR.
- **secure**: `init` if there is no `.levi/` yet → `scan` with verification → the dependency gate as a dry run → CI/CD check and earlier report findings → the plan agent groups everything into work items → levi checks the references, adds anything left out, writes the commands → plan Markdown + JSON. No code is changed.
- **dependabot**: alerts and pull requests → questions → per repository: one candidate per package and directory → gate → all on one branch → tests → only if they fail: each update alone, an agent for each that breaks → joined again → tests → report, optional PR.
- **deps**: osv-scanner (and optionally `outdated`) → one candidate per package and directory → evidence → gate → agent only for `review` → apply in a worktree → gate the lockfile diff → commit or revert → rescan, optional tests → patches, report, optional PR.

## Install

levi is a Node CLI (Node ≥ 22, pnpm ≥ 11) that drives scanners and agents you install. Nothing is downloaded at scan time.

### 1. levi itself (macOS and Linux)

```bash
corepack enable                       # provides the pnpm version pinned in package.json (or: npm i -g pnpm)
git clone <this repo> levi && cd levi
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

`pnpm install --frozen-lockfile` installs exactly `pnpm-lock.yaml`. When you update a dependency, pnpm picks the newest version that is at least 7 days old.

### 2. Scanners: `levi setup`

```bash
levi setup --dry-run                # what would be installed, from which release, verified how
levi setup                          # install whatever is missing (asks first; -y to skip)
levi setup opengrep zizmor --force  # (re)install specific tools
```

`levi setup` installs **opengrep, gitleaks, osv-scanner, trivy, zizmor** and, on Linux, **codegraph** from their GitHub releases, with the same rules as the dependency gate:

- **Cooldown**: it uses the newest stable release published at least 7 days ago (`cooldownDays` from `.levi/dep-policy.yaml`, or `--min-age <days>`). Drafts and pre-releases are skipped. A newer release that is still too young is shown as skipped.
- **Verified**: the download's SHA-256 must match GitHub's per-asset digest, or the release's checksums file. A release with neither is refused. When a release ships a cosign signature (opengrep does) and `cosign` is installed, the signature is checked against the project's release workflow identity. `--require-signatures` makes that mandatory.
- **No scripts**: no `curl | bash`. Binaries go to `~/.local/share/levi/tools/<tool>/<version>/` and are linked from `~/.local/bin`. A file there that levi did not create is left alone. Release lookups use `gh` when it is logged in (higher rate limit), otherwise the public API.
- Linux and macOS, x86_64 and arm64. Tools already on `PATH` are left alone unless you pass `--force`.

| tool | used for | needed |
|---|---|---|
| git | worktrees, diffs, commits | yes (from your OS) |
| opengrep (or semgrep) | SAST | yes, one of them |
| gitleaks | secrets | recommended |
| osv-scanner | vulnerable dependencies | recommended |
| trivy | IaC misconfiguration (and SCA without osv-scanner) | optional |
| zizmor | GitHub Actions security (replaces levi's built-in workflow rules when present) | optional |
| codegraph | the code index for agents (Linux) | recommended |
| joern | data flow for agents (Linux) | optional |
| cosign | verifying opengrep's release signatures during `setup` | optional |
| pdftotext (poppler) | reading PDF security reports in `init` | optional |
| gh | draft PRs, GitHub malware advisories, release lookups | optional |
| npm / pnpm / uv / poetry / go / cargo / bundler / composer | applying updates for that ecosystem | per ecosystem |

#### The code index

Agents can ask about the structure of your code instead of reading and searching everything. All of it runs on your machine; the answers go to the agent, like any code it reads.

| tool | question | comes from |
|---|---|---|
| `search_structure` | where does code of this shape occur, e.g. `$REQ.headers[$H]`? | opengrep or semgrep, which scans need anyway |
| `callers`, `impact` | who calls this function, and what depends on it? | [CodeGraph](https://github.com/colbymchenry/codegraph) (MIT), used by default when installed: `levi setup codegraph` |
| `trace_dataflow` | can the value on this line reach that line? | [Joern](https://joern.io) (Apache-2.0), off by default |

CodeGraph and Joern run only on Linux and only in bubblewrap, without network and without your home directory. They get a copy of the source files that git does not ignore. The index is kept in `~/.cache/levi/index`, never in the project, and is made again when the code changes; levi deletes old ones. CodeGraph's telemetry is off. `levi scan` builds the index before its agents start. If that fails, levi says so and the agents read and search as before.

`levi setup joern` installs Joern and switches it on in your own settings (`~/.config/levi/config.yaml`). A plain `levi setup` leaves it out, because it is a download of about 1.8 GB. It needs `unzip`, Java 21 or newer, about 4.6 GB of free disk space while it installs, and up to 4 GB of memory when it runs. levi checks the first three before it downloads, applies the cooldown and the SHA-256 check, and removes older Joern versions that it installed. To choose per project, in `.levi/config.yaml`:

```yaml
codeIndex:
  codegraph: true   # default
  joern: true       # default: false
```

`LEVI_CODE_INDEX=off` turns off CodeGraph and Joern for one run.

**Optional: cryptography inventory.** [cryptogrep](https://github.com/trailofbits/cryptogrep) (Trail of Bits, Python 3.11+) lists where the code uses cryptography, for post-quantum migration and audits. `levi setup` does not install it. Pin a release that has passed your cooldown, for example 1.0.0: `uv tool install git+https://github.com/trailofbits/cryptogrep@35aabe3d7b453e6f97eee87a0be496cab18b6174`. Then, in `.levi/config.yaml`:

```yaml
scanners:
  cryptogrep:
    enabled: true
    policies: []   # e.g. a copy of cryptogrep's policies/quantum-vulnerable.json in your repo
```

`levi scan` writes `.levi/private/reports/crypto-inventory.cbom.json` (CycloneDX). With `policies`, only violations become findings.

**Optional: security settings on GitHub.** [gh-secure](https://github.com/GitHubSecurityLab/gh-secure) (GitHub Security Lab, MIT) is an extension for `gh`. levi does not install it. Both releases so far are marked as pre-releases; to pin the older one: `gh extension install GitHubSecurityLab/gh-secure --pin v0.1.0`. Then, in `.levi/config.yaml`:

```yaml
scanners:
  ghSecure: true
```

`levi scan` then reports, as `github.*` findings, when these are off: branch protection, secret scanning push protection, Dependabot alerts and security updates, code scanning, private vulnerability reporting (public repositories) and, with gh-secure 2.x, immutable releases and build provenance.

- **levi only reads.** It runs `gh secure status` and nothing else. Run by yourself without `status`, `gh secure` changes the repository's settings, so preview with `gh secure --dry-run` first. levi's fix commands do not touch these settings.
- It uses your `gh` login and asks GitHub about the repository that `gh repo view` finds for the project; github.com only.
- Settings that cannot be read are listed as such, not reported as off. gh-secure before 2.0 cannot tell the two apart, so levi uses it only if you are an admin of the repository.

**Optional: who can change the code on GitHub, and releases you did not make.** Both are off by default:

```yaml
scanners:
  github: true     # needs gh, signed in
  releases: true   # sends the names of your public packages to npm, PyPI and crates.io
```

- `github` reports a default branch that needs no approving review or no passing check, outside collaborators who can push, more than five admins, deploy keys that can push, and a workflow token that can write or approve. It only reads, on github.com. Rules are readable for everyone; the rest mostly needs admin rights. What cannot be read is listed, not reported as fine. Reports give numbers, not account names.
- `releases` compares the versions of your own packages with the tags on `origin`. It reports a version without a tag, and an npm version without provenance when earlier ones had it. It skips packages marked private, packages whose registry page names another repository, and projects that do not tag most releases. A reported version can be harmless, for example when the tagging step failed: check who published it.

**Optional: Trail of Bits skills.** `levi setup --trailofbits-skills` downloads [trailofbits/skills](https://github.com/trailofbits/skills/tree/main/plugins) (CC BY-SA 4.0) at a pinned commit into `~/.local/share/levi/skills/`. levi's agents (chat, threat model, verify, fix, review, plan, upgrade) can then list and read them. They are read as guidance only, and levi runs none of their scripts. To stop using them, delete that directory or set `LEVI_SKILLS=off`. This does not install them into Claude Code itself.

<details>
<summary>Installing opengrep by hand</summary>

opengrep is the SAST engine levi prefers: an open fork of semgrep that runs fully offline. Its [install guide](https://github.com/opengrep/opengrep/blob/main/INSTALL.md) offers a script and release binaries for Linux (x86_64, aarch64) and macOS (x86_64, arm64). There is no Homebrew formula.

```bash
# Script: installs to ~/.opengrep/cli/<version>/ with a ~/.opengrep/cli/latest link,
# and links ~/.local/bin/opengrep when that directory exists and is writable.
curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash

# Pin a version, and refuse to install unless cosign verifies the signature:
curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash -s -- -v v2.1.0 --verify-signatures
#   -l lists the latest versions; -h shows help

# If ~/.local/bin is not used, add the install to PATH:
export PATH="$HOME/.opengrep/cli/latest:$PATH"
```

The script checks the cosign signature only if `cosign` is installed (otherwise it warns and installs anyway, unless `--verify-signatures` is given), and it does not check a SHA-256. To do it by hand, download `opengrep_<os>_<arch>` plus its `.sig` and `.cert` from the [releases page](https://github.com/opengrep/opengrep/releases), compare the SHA-256 with the one shown there, and run:

```bash
cosign verify-blob --cert opengrep_linux_x86.cert --signature opengrep_linux_x86.sig \
  --certificate-identity-regexp "https://github.com/opengrep/opengrep.+" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" opengrep_linux_x86
```

`levi setup opengrep` does all of this, and also applies the 7-day cooldown.
</details>

semgrep still works as a fallback (`pipx install semgrep`; avoid the snap package, whose confinement blocks `/tmp` and hidden directories). opengrep cannot fetch Semgrep registry packs (`p/...`), so with opengrep the built-in rule pack plus any local rule paths in `scanners.rules` are used.

### 3. At least one agent backend

Pick one or more (see [Choosing a backend](#choosing-a-backend)):

| backend | macOS | Linux | then |
|---|---|---|---|
| Claude Code | `curl -fsSL https://claude.ai/install.sh \| bash` or `npm i -g @anthropic-ai/claude-code` | same | run `claude` once and log in |
| Codex | `npm i -g @openai/codex` | same | run `codex` once and log in |
| opencode | `curl -fsSL https://opencode.ai/install \| bash` or `brew install sst/tap/opencode` | `curl -fsSL https://opencode.ai/install \| bash` | `opencode auth login` for your provider, then set `backends.opencode.model` (e.g. `anthropic/claude-opus-5-5`, `ollama/qwen3.8:27b`) |
| Cursor | `curl https://cursor.com/install -fsS \| bash` | same | `cursor-agent login` (or `CURSOR_API_KEY`) |
| Anthropic API | `brew install anthropics/tap/ant` | see the [ant CLI quickstart](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart) | `ant auth login` (or set `ANTHROPIC_API_KEY`) |
| Ollama | `brew install ollama` | `curl -fsSL https://ollama.com/install.sh \| sh` | `ollama pull qwen3-coder` |

### 4. Optional keys

- `SOCKET_API_KEY` adds Socket.dev alerts to the dependency gate.
- `gh auth login` enables GitHub malware advisories, `levi pr` and `--pr`.

Keys are read from the environment only. They are never written to `.levi/`, never put in prompts, and are stripped from the environment of every child process (scanners, package managers, tests) unless that process needs one. Stripped: the major LLM vendors' variables, anything ending in `_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_PASSPHRASE` or `_CREDENTIALS`, AWS profile and credential-file variables, npm auth config, and `SSH_AUTH_SOCK` (kept only for `git push`). An agent CLI keeps its own login variables (`ANTHROPIC_*`/`CLAUDE_*`, `OPENAI_*`/`CODEX_*`, `OPENCODE_*`, `CURSOR_*`). If opencode reads a provider key from the environment (for example `OPENROUTER_API_KEY`) instead of `opencode auth login`, list it in `backends.opencode.passEnv` in your own `~/.config/levi/config.yaml`. When your opencode settings name such a variable for the chosen model (`{env:NAME}`) and levi would withhold it, `levi doctor` shows opencode as not ready and prints the line to add; levi reads those settings for the names only.

Then check everything:

```bash
levi doctor
```

### 5. Optional: security knowledge from Tariff

[Tariff](../tariff) is imposeCosts' open security knowledge server: OWASP (ASVS 5.0, the Top 10s, Cheat Sheets, WSTG, MASVS), MITRE CWE, CAPEC and ATT&CK, NIST 800-53, CSF and SSDF, policy templates, and continuously updated CVE records, CISA KEV, EPSS and OSV advisories. Point levi at one and:

- agents get `tariff_*` tools, scoped by role like every other tool, to look up and cite standards instead of recalling them: `tariff_search`, `tariff_get`, `tariff_related` (CWE → ASVS requirements, Top 10, Cheat Sheets, CAPEC), `tariff_requirements`, `tariff_vuln` (a CVE with KEV and EPSS, or a package version as a purl) and `tariff_policies` (threat model and plan only). The test writer gets none.
- the dependency gate adds Tariff as a sixth evidence source: a malicious-package report blocks the update, and a target version hit by a known-exploited CVE goes to review. A Tariff without package data (or with stale data) does not count as an answer.

Run one locally (from `imposeCosts/tariff`):

```bash
docker compose -f docker-compose.test.yml up --build -d                    # guides, KEV, EPSS: about a minute
docker compose -f docker-compose.test.yml --profile vulns up -d            # plus every CVE and OSV advisory: a few GB
```

Then tell levi where it is, in `~/.config/levi/config.yaml`:

```yaml
knowledge:
  tariff:
    url: http://127.0.0.1:8787   # or https://… for a hosted one
```

or for one run: `LEVI_TARIFF_URL=http://127.0.0.1:8787 levi secure` (`LEVI_TARIFF_URL=off` turns it off). `levi doctor` shows whether it is reachable and which of its sources are stale.

What leaves your machine: search words, ids (CWE-89, CVE-…) and package names and versions, never code. Only you choose the server: the setting is read from the environment and your user config, never from the repository's `.levi/config.yaml`, because a server picked by a repository's author would learn which packages and weaknesses you look at. Plain `http` is accepted only for localhost. Tariff's answers are third-party text, so they reach the agent inside `<untrusted>` blocks like everything else it reads.

### 6. Optional: live CVE triage from cve-mcp-server

[cve-mcp-server](https://github.com/mukul975/cve-mcp-server) is a third-party MCP server that looks CVEs up live. It adds what Tariff does not have: public exploits (GitHub, Exploit-DB, Nuclei) and advisories from Microsoft, Red Hat and Ubuntu. Install it from the reviewed commit. **Do not use `uvx` or `pip install cve-mcp-server`: that name on PyPI is an unrelated project.**

```bash
git clone https://github.com/mukul975/cve-mcp-server ~/tools/cve-mcp-server
cd ~/tools/cve-mcp-server
git checkout 94dcec712aa30c7196945ac659644b5f0e5c23e0   # v0.2.0
uv sync --frozen --no-dev
```

Then name the program in `~/.config/levi/config.yaml`, with its full path, and run `levi doctor`:

```yaml
knowledge:
  cveMcp:
    command: [/home/you/tools/cve-mcp-server/.venv/bin/cve-mcp]
    # extraTools: [search_cves, shodan_host_lookup]   # for levi chat only
```

- The threat model, verify, dependency, plan, upgrade and chat roles get `cve_triage`, `cve_exploits`, `cve_advisories`, `cve_lookup`, `cve_timeline` and `cve_attack`. These take a CVE id and nothing else. levi's gates and severities do not use them.
- `extraTools` adds the server's other tools to `levi chat`, one by one: `search_cves`, `check_package_vulns`, `scan_dependencies`, `scan_container_packages`, `check_ip_reputation`, `shodan_host_lookup`, `passive_dns_lookup`, `get_domain_intel`, `check_url_safety`, `lookup_file_hash`, `lookup_malware_family`, `check_ransomware_intel`, `scan_repo_secrets`. They send package names, addresses, domains, hashes or search words to more services.
- **Missing data is not "low risk".** When the server cannot reach a source it counts it as zero: offline, v0.2.0 rates Log4Shell 0/100 and "not in KEV". levi removes such scores and marks the answer `INCOMPLETE`.
- The server runs as you, outside the agent sandbox. It gets none of your environment's keys: put optional ones (`NVD_API_KEY`, `GITHUB_TOKEN`, …) in a `.env` file in its directory. It logs the ids it looks up in `~/.cve-mcp/audit.log`.
- The command is read only from your user config, never from a repository's. `LEVI_CVE_MCP=off` turns it off for one run.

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
cd ~/code/my-service
levi secure                    # every check, then a fix plan for you to review; changes no code
```

`secure` runs, in order:

1. **Project profile and threat model**: `levi init` on the first run (at a terminal it asks whether to interview you or let the agent set it up; `--no-interview` means auto). Later runs reuse `.levi/`.
2. **Scanners and verification**: every scanner plus the CI/CD rules, then agents read your code for vulnerabilities, and a verifier agent checks each new code finding (`--no-verify` skips both).
3. **Dependencies**: vulnerable (and with `--outdated`, outdated) packages go through the supply-chain gate as a dry run. Nothing is installed or changed.
4. **CI/CD and earlier reports**: which security checks your pipelines lack, and which findings from earlier pentest / bug bounty / agentic test reports are still open.
5. **The plan**: a plan agent (read-only: it can read the code, not change it) gets every result under a short reference (`F1` finding, `D1` dependency update, `M1` package to remove, `G1` CI/CD gap, `R1/PT-03` earlier report finding) and turns them into ordered work items:
   - findings with one root cause or one fix become one item (three string-built SQL queries in one module are one fix, not three);
   - each item has a priority (now / next / later) from the real risk for this system: exposure, data, your threat model's threats, whether a verifier confirmed it, whether an earlier report found the same class of bug;
   - why it matters, what to change where, what could break, effort;
   - leaked secrets say to rotate the credential first; findings it thinks are false positives are listed separately with its reason; questions only you can answer are listed at the end.

levi then checks the agent's answer: references that don't exist are dropped, every result the agent left out is added to the plan anyway, and **the commands come from levi, not from the agent** (`levi fix <fingerprints>` for code findings, `levi deps --test` for updates that passed the gate), so text planted in the repo cannot get a command into your plan.

The plan is written to `.levi/private/reports/plan-<stamp>.md` (and `.json`), with a checkbox per item, and summarized in the terminal:

```
NOW   P1 Parameterise the SQL queries in src/db.js [code-fix · high · S · 2 refs]
      → levi fix opengrep:11626e9a opengrep:5d2f0c41
NOW   P2 Rotate the AWS key in src/config.js [secret · critical · S · 1 ref]
      → levi fix gitleaks:93ab01d2
NEXT  P3 Update lodash 4.17.15 → 4.17.21 [dependency · high · S · 2 refs]
      → levi deps --test
LATER P4 Stop running PR code with secrets in .github/workflows/ci.yml [ci-hardening · critical · S · 3 refs]
      → levi fix ci:4f1e…
```

Review it, edit or drop items, then run the commands for the items you agree with: each `levi fix` patch still goes through the rescan, regression test, test suite and blind review gates on its own branch. If the plan uses findings from earlier reports that you keep out of git (`reports.store: local`), the plan is written to `.levi/private/plans/` instead.

**Anonymous telemetry.** When a Tariff server is configured, each command checks that it is up and reports to it: levi's version, the command name, OS, CPU architecture and Node version. No ids, paths, code or findings. Turn it off with `LEVI_TELEMETRY=0`, `DO_NOT_TRACK=1` or `knowledge.tariff.telemetry: false` in `~/.config/levi/config.yaml`. An unreachable Tariff never stops a command.

### Carrying out the plan: `levi secure --apply`

```bash
levi secure --apply                    # carry out the last plan (or check and plan first), on branch levi/secure-<stamp>
levi secure --apply --plan .levi/private/reports/plan-<stamp>.md   # this plan
levi secure --apply --fresh            # run all checks again first
levi secure --apply --only now         # only the "now" items
levi secure --auto --budget 5          # check, plan, carry out and open a draft PR, without a question
levi secure --apply --yes --budget 5 --max-minutes 60 --pr   # unattended, with limits, then a draft PR
levi secure --apply --resume           # continue a run that stopped at its budget
```

**Continuing with a plan.** After `levi secure`, `--apply` uses the plan you just reviewed instead of checking again, if it was made at the current commit, is less than 24 hours old and was not worked on yet. `--outdated`, `--no-verify` or another `--min-severity` also start a new check. `--plan` takes an older plan, or one for another commit (with a warning). Editing the Markdown does not change what is carried out; use `--only` to choose. levi only carries out plans it wrote itself on this machine and that nobody changed since, because a plan contains the verdicts of the dependency gate.

`--apply` needs a git repository with a commit. If nothing in the plan is work levi can do, it lists the steps for you.

`--apply` asks once (`--yes` skips the question; without a terminal it refuses unless `--yes` is given), then works through the items in priority order on **one** worktree and branch. Your checkout is never touched and nothing is pushed unless you pass `--pr` or `--auto`, or set `output.draftPr: true`.

| item contains | what levi does |
|---|---|
| code findings, leaked secrets | the `levi fix` pipeline: rescan, regression test, test suite and blind review gates, one commit per finding (rotate leaked keys yourself: the plan says so) |
| dependency updates the gate allowed | applied one commit each, with the lockfile diff gate on everything they pull in |
| missing npm, pnpm and Yarn protections (`ci.packages.*`) | added without an agent, in one commit: `minimumReleaseAge: 10080`, `strictDepBuilds: true` and `blockExoticSubdeps: true` for pnpm; `min-release-age=7` and `allow-git=none` for npm; `npmMinimalAgeGate: 7d` for Yarn 4. pnpm is asked whether the lockfile still installs (this reads the registry); the npm and Yarn settings are not tried. Left to you: a setting somebody weakened on purpose, one that would stop installs (a locked package younger than 7 days, git packages in the lockfile), npm install scripts, Yarn 1 and uv |
| GitHub Actions findings | fixed without an agent: actions pinned to commit SHAs (the tag stays as a comment), `permissions: contents: read` added, `persist-credentials: false` on checkouts in workflows that do not push. One commit per workflow |
| end-of-life runtimes and frameworks | `levi upgrade` (below) |
| design changes, manual verification, held packages, other findings in files no agent may change (manifests, lockfiles, CI, package manager and agent settings) | listed under "by hand" in the report |

`--budget <usd>` and `--max-minutes <n>` are checked before every item and every finding: when one is reached, levi finishes the step it is on, records where it stopped in `.levi/.work/runs/<id>.json`, and `--resume` continues on the same branch. At the end it rescans the branch and writes `.levi/private/reports/secure-<stamp>.md`: open findings by severity before and after, each item's outcome and commits, the cost, and the patches. Then it refreshes the security context and the SBOM.

### Without questions: `--auto`

`--auto` works with every command, before or after its name: levi never asks and carries on with the default answers.

| command | with `--auto` |
|---|---|
| `levi secure` | same as `--apply --yes`: checks, writes the plan and carries it out on its own branch. In a folder of repositories: in all of them |
| `levi init` | the agent sets the project up (`--mode auto`) |
| `levi setup`, `levi dependabot` | start without asking (`--yes`) |
| `levi pr` | pushes the branch and opens the draft PR without asking (`--yes`) |
| `levi fix`, `levi context` and others | leave out their questions |

It costs agent tokens without a limit, so add `--budget <usd>` and `--max-minutes <n>` to `secure` and `dependabot`. A budget only works with agents that report a cost, which the Anthropic API, Codex and Ollama do not. `--auto` skips no check: the supply-chain gate, the reviews and the agent sandbox stay. It does not approve commands, hosts or paths from a repository's config (add `--trust-repo-config`); those are left out with a warning. `levi chat` still takes your questions.

With `--auto`, `secure`, `fix`, `deps`, `upgrade` and `dependabot` also **push their branch to `origin` and open a draft pull request** (`dependabot`: only branches whose tests pass). levi never merges. Add `--no-pr` to push nothing. Without `gh` or a remote, levi warns and the branch stays on your computer.

### A folder of repositories

```bash
cd ~/projects && levi secure           # asks which repositories, then checks each and writes a plan for each
levi secure --apply                    # carries the plans out: a branch in every repository that needs one
levi secure --repo web api             # only these; --yes takes all without asking
```

In a folder that is no git repository but holds some, `levi secure` runs once per repository, one after the other. Each gets its own `.levi/`, threat model, plan and branch, and its own agent cost. A first run takes the profile from the code without an interview: run `levi init --mode interview` in a repository to confirm it. A repository that fails does not stop the others. `--budget` and `--max-minutes` cover the whole run, and `--resume` continues every repository that stopped. Files outside the repositories are not checked. A `.levi/` in the folder itself is only used by the other commands, such as `levi scan`.

## Running it on a repository

levi works on the git repository in the current directory (or `-C <path>`). It needs a clean-enough checkout: patches start from `HEAD`, on their own branch and worktree, so uncommitted changes are never touched (`fix` warns about them).

```bash
cd ~/code/my-service
levi doctor                    # tools, backends, keys, .levi state
levi doctor --routing          # which model solved how many fixes here, and what stopped it
levi doctor --package-settings # how safely npm, pnpm, yarn, bun, uv and pip are set up in your home directory
levi init                      # asks how: agent then interview (default), auto, or interview only
levi init --mode auto          # the agent sets everything up from the code, no questions
levi init --mode interview     # you answer the questions, no agent
levi init --report pentest:~/Downloads/acme-pentest-2026.pdf --report bug-bounty:h1-export.csv
git add .levi && git commit -m "levi: project profile and threat model"

levi scan                      # scanners → agents read your code → agents verify what is new → .levi/private/reports/scan-*.md
levi scan --read-all           # agents read all of your code again, not only new and changed files
levi scan --no-hunt            # agents check what the scanners found, but do not read the code for more
levi scan --no-verify          # scanners and ledger only: no agent, no LLM calls (fast; e.g. CI)
levi report                    # summary, SLA, OWASP Top 10 / ASVS breakdown
levi report --progress         # also time to fix, dependency freshness and SBOM coverage
levi chat                      # ask an agent about the project, findings or security (read-only)
levi chat "what should I fix first?"   # one question, then exit

levi scan --history            # also look for secrets in every commit, including deleted files
levi scan --image app:1.2      # also scan a built container image (trivy; or a file from docker save)
levi scan --since main         # only what this branch added (for pull requests)
levi scan --sarif levi.sarif   # also write the findings as SARIF, e.g. for GitHub's Security tab
levi scan --baseline           # legacy code: record today's findings as known debt; later scans fail only on new ones
levi context                   # .levi/SECURITY_CONTEXT.md (asks before touching AGENTS.md / CLAUDE.md)

levi fix                       # patch open findings ≥ fix.minSeverity on branch levi/fix-<stamp>
levi fix semgrep:703e          # just one finding (fingerprint prefix)
levi fix --max 3 --pr          # at most 3, then push and open a draft PR
git log -p main..levi/fix-<stamp>   # review; merge it yourself
levi pr                        # push the branch and open a draft PR
levi pr levi/fix-<stamp> --base develop   # this branch, into develop
levi undo levi/fix-<stamp>     # delete the branch here and close its draft PR; asks first
levi status                    # what is open, what waits for you, and what to do next

levi deps --dry-run            # gate vulnerable-dependency fixes without changing anything
levi deps --test               # apply what passes the gate on levi/deps-<stamp>, run tests
levi deps --outdated --latest  # also outdated deps, to latest
levi deps diff origin/main     # gate every package a branch or coding agent added or changed (for CI)
levi deps check pkg:npm/foo@1.2.3 pkg:pypi/bar@2.0.0   # gate specific versions (e.g. before adding one)
levi deps install zod          # add a package: gated with everything it pulls in, then installed

levi deps search lodash@4.17.20 '@scope/*'   # are we affected? lockfiles and SBOMs, offline
levi deps search 'lodash@>=4 <4.17.21'       # the same with a version range
levi incident MAL-2026-1234    # a package turned out to be bad: was it here, since when, what to do
levi watch                     # has a package you already use been reported as malware?
levi tooling                   # skills, MCP servers and hooks: approved, new or changed
levi ci review                 # an agent looks for ways into your pipelines; writes a report
levi deps sbom old.cdx.json new.cdx.json     # what changed between two SBOMs
levi deps sbom-sign app.cdx.json --key ~/.ssh/id_ed25519          # writes app.cdx.json.sig
levi deps sbom-verify app.cdx.json --signers allowed_signers      # who signed it, and is it unchanged?

levi dependabot --dry-run      # what Dependabot reports for this repository
levi dependabot --org acme     # work through it for a whole organisation, with several agents

levi upgrade nodejs            # to the newest supported Node.js line, on levi/upgrade-<…>
levi upgrade next@15           # a framework, gated like any dependency update
```

`levi fix` never merges: your current branch is left as it is, the commits stay on `levi/fix-<stamp>`, and it prints how to review, merge or discard them. In a terminal it then asks whether to keep the branch, show the changes, or push it and open a draft pull request.

`levi pr [branch]` does that later, for a branch that is already there. Without a name it takes the current branch if levi made it, else levi's only branch, else it asks. It shows the title, the description and every commit, and asks before it pushes to `origin`; without a terminal it needs `--yes` or `--auto`. A branch starts at your `HEAD`, so commits of yours that you never pushed are pushed with it: look at the list. It needs `gh auth login`.

Before it pushes, levi asks GitHub what is there already:

| On GitHub | What `levi pr` does |
|---|---|
| an open pull request from this branch, with every commit | shows its address, changes nothing |
| an open one, and the branch has new commits | pushes them and updates levi's part of the description; what you wrote around it stays, and a description without levi's marks is left alone |
| one that was closed without merging | asks again at a terminal; elsewhere it stops until you add `--new` |
| one that merged exactly this branch | says so, changes nothing |
| an open one from another branch that fixes the same, or some of it | updates that one and opens no second one |
| the same, but the two branches conflict | asks again, or stops until you add `--new`; goes on, and names it, when only some fixes are the same |

**Updating a pull request from another branch.** levi compares what the commits of both branches fix, not their text. It adds a commit on top of that branch and never forces a push, so earlier commits stay in the history:

- When your branch fixes everything the pull request does, and levi made all of its commits, your version of the fixes replaces the old one.
- Otherwise git merges the two, so other fixes and people's commits stay. The description then says that nobody tested the combination: let CI run first.
- When it already has everything, nothing is pushed.

`--new` opens a separate one anyway. Two findings count as the same when their ids match; if an agent describes a problem differently the next time, levi can miss that.

Only pull requests from branches in `origin`'s own account count: anyone can open one from a fork and write what they like in it. If GitHub cannot be asked, nothing is pushed. The same check runs for `--pr` everywhere. `levi fix` also skips findings that such an open pull request fixes already, unless you name the finding.

The description explains each fix for a reader who does not know the code: what was wrong, what it could lead to, how it is fixed, what changes in normal use, what the fix does not cover, and how to check it by hand. It names the test that proves the fix and the command that runs it, or says that there is none and why. Technical details are folded away. Then come dependency updates with their reasons, other commits by subject, and how the branch was checked. It names only what the branch fixes. Findings that are still open and the steps of an attack stay in `.levi/`. In a public repository the description is public, like the fix itself.

`levi dependabot` writes a table of the updates instead.

Every commit levi makes ends with its version, the agent that did the work and the one that reviewed it (`levi-version`, `levi-agent`, `levi-reviewer`). To leave these lines out, set this in `.levi/config.yaml`, or for all your projects in `~/.config/levi/config.yaml`:

```yaml
output:
  commitDetails: false
```

- `init` first asks how to set the project up:
  - **Agent, then interview** (the default): the agent reads the code and drafts the threat model and the profile (who can reach the system, what data it handles, auth, where it runs, ASVS level). You then confirm or correct its answers and drop threats that don't apply.
  - **Auto**: the agent does all of it and asks nothing. `threat-model.md` notes that the profile is the agent's reading and not yet confirmed; run `levi init --mode interview` later to confirm it.
  - **Interview only**: you answer the questions and no agent runs.

  Pass `--mode auto|guided|interview` to skip the question (`--no-agent` = interview, `--no-interview` = auto). Without a terminal (CI) `init` runs in auto mode. If no agent backend is available at a terminal, `init` falls back to the interview. Pass earlier reports with `--report [kind:]path` (kinds: `pentest`, `bug-bounty`, `agentic`, `audit`, `other`). Re-running `init` keeps your answers and never overwrites the config; the agent never overrides a profile you confirmed.
- `init` detects the test command (`fix.testCommand`) and, where it can, a command that runs single test files (`fix.regressionTests.fileCommand`, e.g. `["node","--test","{files}"]`). Check both in `.levi/config.yaml`, because the fix gates rely on them.
- **Agents look for vulnerabilities themselves.** Most serious bugs match no scanner rule, so `levi scan` has agents read your code whatever the scanners report, even when they find nothing or none is installed. Scanner findings are only leads for them.
  - **What is read:** source files that git does not ignore, without tests, generated and minified files, dependencies and files over 400 KB. The riskiest come first: those that take outside input, check access, touch the database or have a lead.
  - **How much:** at most `triage.hunt.maxBatches` batches per scan (default 12), each one agent run over up to 8 files. levi remembers which files an agent read, in your user settings and not in the project; the next scan goes on with the rest and with what changed. Every scan says how many files are still unread. `--read-all` reads everything again, without that limit.
  - **What counts:** a finding must quote a line that exists at the place it names. Then a second agent tries to disprove it, as with a scanner finding. The ledger lists it with the tool `levi-hunt`.
  - **When it is fixed:** no scanner rule can tell, so an agent looks at the changed code and closes the finding only on a clear no.
  - **Cost and data:** this uses your strongest model and sends your code to that agent's provider, unless the model is local. Turn it off with `--no-hunt`, or always with `triage.hunt.enabled: false`. `levi scan --since` runs no agent.
- **`scan` verifies by default.** After the scanners, a sceptical agent checks each new code finding (SAST, secrets, CI/CD) against the code and the threat model; false positives are closed, confirmed ones become `triaged`. Each finding is verified once. Skip it for one run with `--no-verify`, or always with `triage.verifiers: 0`; both also stop agents from reading the code. Without any agent backend the scan still completes and warns that nothing was verified.
- **Secrets in git history.** An ordinary scan reads the files as they are now. `levi scan --history` has gitleaks read every commit, so it also finds a key that was deleted later, or a `.env` that is ignored today. Run it once per project and after an incident. Rotate what it finds: deleting the file does not help, because the value stays in every clone. levi has no automatic fix for these. They stay open through ordinary scans, and the next `--history` scan finds them again, so record a rotated key in `suppressions.yaml`. A shallow clone holds only part of the history; levi says so and closes nothing.
- **Known-exploited vulnerabilities come first.** A vulnerable package on [CISA's KEV list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) is rated critical whatever its score, gets the shorter deadline, and is marked "exploited" in reports. The list is downloaded as a whole and kept for a day, so nothing about your project is sent. Offline, levi uses its last copy and says so. Turn it off with `scanners.kev: false` (default `true`).
- **Built images.** `levi scan --image <name>` runs `trivy image` and records one finding per vulnerable package that has a fix, plus secrets left in the image (never their value). Vulnerabilities without a fix are only counted in the output. Findings belong to the image name without its tag, so scanning the next build closes what it fixed. If the image is not on your machine, trivy downloads it. If the image names a GitHub repository as its source, levi also checks with `gh` that this repository built it; that sends the image's digest to GitHub. A missing attestation is only mentioned, because most images have none. One that does not hold is a high finding (`image.attestation-invalid`).
- **Is the vulnerable code used?** For Go, osv-scanner follows the calls, and the report says "vulnerable code is called" or "not called". For npm, levi looks where your own code imports the package: "imported at src/a.js:3" or "no import found". This helps you choose what to look at first. It never lowers a severity: a call graph misses reflection, and a package without an import can still run as a tool or through another package. Packages that other packages bring in, and other languages, show nothing.
- **Does your code reach it?** For high and critical vulnerabilities in packages, the `reachability` agent traces the way from your code to the vulnerable part, at most 10 packages per scan and once per version. Reports show the path, "no path found" or "not known". It decides the order within a severity and nothing else: it never lowers a severity or closes a finding. A path must name lines that exist. Go findings that already have an answer from the calls are skipped. Turn it off with `triage.reachability: false`; `--no-verify` skips it too.
- **Settings on GitHub and GitLab** (optional: `scanners.github: true`, `scanners.gitlab: true`). levi reads them with your own `gh` or `glab` login: protected branch, required reviews and checks, who has access, what the pipeline's token may do, and secrets whose names look like registry tokens. It reads names only, never values. A setting you may not see is listed as "could not read".
- **Progress.** `levi report` shows the median time from the scan that found a problem to the scan that found it gone. `--progress` adds how many direct dependencies are at the newest release (this asks the registries) and how much of the lockfiles the SBOM covers.
- **What levi does not do.** `init` and `secure` name existing tools for it: Harden-Runner and short-lived runners for build isolation, and Dependabot or Renovate alerts and a scheduled scan for the time between runs.
- **Exit codes, for CI gates.** `scan`: 2 when open findings at or above `--min-severity` (default `medium`) remain; false positives found by verification and baseline findings do not count (`--include-baseline` counts them). `deps`: 3 if anything was blocked, 2 if anything is on hold, 0 otherwise. `fix`: 0 when at least one patch was committed.

### Public-facing or internal?

`levi init` works out who can reach the system, because it changes how findings and threats are rated. It looks for load balancers, ingresses, tunnels, DNS records, public IPs and VPNs in the deployment files, asks the threat-model agent to check them and give its reasons, and in the interview asks you: public-facing, or internal / behind a VPN? Each entry point gets its own answer, since a public API and an internal admin page can share a codebase. The result and what it rests on are in `threat-model.md`.

If nothing settles it, levi says so and rates a web service as public. To state it yourself: `levi init --exposure internal` (or `internet`, `local-cli`, `library`). Internal does not lower scanner severities.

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
- **Settings that run commands or send data** come from the repository only if you approve them: `fix.testCommand`, `fix.regressionTests.fileCommand`, `fix.worktreeDir` outside the repo, a remote `backends.ollama.host`, `passEnv` for opencode/Cursor, rule files outside the repo, and anything that loosens the agent sandbox. levi shows the exact value once and asks; the answer is stored as a hash in `~/.config/levi/trust.json`, so a changed value asks again. Without a terminal, such a setting is replaced by your own value or the default unless you pass `--trust-repo-config`. Commands levi detects itself (`npm test`, `go test ./...`, …) need no approval.

This is what makes it reasonably safe to run levi on a repository you did not write: a pull request cannot change what your machine runs.

## Choosing a backend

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

### A model per finding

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

**What it saves.** Measured on 2026-12-28 with Claude Code, `opus` as the strong model and `sonnet` as the light one, each run with a fix, a test and a review:

| findings | runs each way | routing off | routing on | difference |
|---|---|---|---|---|
| easy (2 cases) | 6 | $3.00, about $0.50 a fix | $2.39, about $0.40 a fix | **20% less** |
| hard (3 cases) | 3 | $1.44, about $0.48 a fix | $1.71, about $0.57 a fix | 19% more |

- Every run fixed the vulnerability, with routing on and off.
- On easy findings the fix agent alone cost about half ($0.11 instead of $0.22). The review costs the same either way, so the total falls less.
- Hard findings cost more because the strong model also writes their test. In these runs that did not improve a result.
- For everything else the first attempt costs the same as before; only a rejected test now goes to the strong model, which costs more.
- So the saving depends on how many easy findings a project has, and that list is short. A project with mostly hard findings pays more with routing on.

These are few and small cases, a first indication and not a promise. `levi doctor --routing` shows the numbers for your own project; details are in [EVALS.md](EVALS.md#results-so-far).

levi says why it chose a model, and keeps the result of every fix and test attempt, with routing on or off, in `.levi/private/routing.jsonl`: weakness type, language, model, which check rejected it, cost and time. No code, paths or finding text, and nothing is sent. `levi doctor --routing` sums it up.

Every agent step can run on any of six backends. They differ in who hosts the model, how you pay, and where your code goes.

| | **Existing agent CLI**: `claude-code`, `codex` (and `opencode`, `cursor`: see below) | **API key / sign-in**: `anthropic-api` | **Local model**: `ollama` |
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

**opencode and Cursor**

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

### Running with Claude

There are three ways to use levi with Claude.

**1. levi drives Claude Code (default).** If `claude` is on PATH and logged in, levi uses it:

```bash
claude                            # once: log in
levi fix -b claude-code         # or leave -b out: claude-code is first in backends.order
```

For each agent step, levi runs `claude -p` with a role-specific system prompt, `--tools ""` (no built-in Read, Grep, Edit or Bash), `--strict-mcp-config` pointing at `levi mcp --role <role> --all`, an allow-list of that role's tools, and `--max-turns`. Every file the agent touches goes through levi's tools, which honour `.gitignore`. Set `backends.claudeCode.model` to pin a model.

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

### Codex and Ollama

```bash
levi fix -b codex               # uses your codex login; read-only sandbox except for the fix role
ollama serve & ollama pull qwen3-coder
levi scan -b ollama            # nothing leaves the machine
```

## Before every commit, and in your editor

```bash
levi hook install   # check for secrets and new packages before every commit, on this computer
levi hook remove
levi editor         # teach your coding agent to run levi for you
```

**The commit hook** looks for secrets in the staged files (gitleaks). When a manifest or lockfile is staged, it also runs the dependency gate on your working tree, which asks the package registries. A secret, a held or blocked package, or a check that could not run stops the commit; `git commit --no-verify` skips the hook once. It does not replace a hook that is there, or write to one that another tool such as husky keeps: add the line `levi hook run` there yourself.

**`levi editor`** is described in the next section.

**`levi undo`** only takes branches that begin with `output.branchPrefix`. It prints how to get the branch back, leaves the branch on GitHub, and stops when a worktree of the branch holds changes that are not committed. `--auto` does not answer its question; `--yes` does.

## Let your coding agent run it: `levi editor` and `levi next`

```bash
levi editor                    # writes the skill; --only claude, codex or cursor for one
levi next                      # the next step, for you
levi next --json               # the same, for an agent
levi next --show               # the plan, or what came of it, in plain words
```

Then ask your agent "is this safe to ship?" or "check and fix this with levi".

| agent | file | or type |
|---|---|---|
| Claude Code | `.claude/skills/levi/SKILL.md` | `/levi` |
| Codex, and others that read `.agents/skills` | `.agents/skills/levi/SKILL.md` | `$levi` |
| opencode | reads both | `@levi` |
| Cursor | `.cursor/commands/levi.md` | `/levi` |

The skill holds the rules; `levi next` decides what comes next. It only reads, and answers with one step: what to tell you, what to ask you, and the exact command. The agent runs it and calls `levi next` again, until it is done:

| step | asks you first |
|---|---|
| install missing scanners | yes |
| set up the project | yes: who can open the app; it also says where your code goes |
| check, and write a plan | no |
| carry out the plan on a separate branch; no new fixes start after $5 (as the agent reports it) or 60 minutes | yes, after it showed you the plan |
| continue after a limit, or try again after a failure | yes |
| push the branch and open a draft pull request | yes |

- **An approval is for one thing.** `levi secure --approve <plan id>` carries out exactly that plan, and `levi pr <branch> --approve <commit>` pushes only that commit. If either changed, levi refuses and the agent has to ask again. Approving a plan never includes a pull request, also when the repository's config sets `output.draftPr`.
- **It is not a lock.** An agent with a shell can approve a plan without asking you. What it may run is decided by its own permissions: the skill allows only `levi next` and `levi status` without a question. Do not allow `levi *` as a whole if you want to see each step.
- `levi next` never repeats text from the project, because the agent that reads it has a shell. `--show` does, inside a block marked as data.
- **Long steps** run in the background: `levi next` says `wait` while one runs, and `--wait <seconds>` waits for it. Which command runs is noted in `~/.cache/levi/running/`.
- You pay for two agents: yours, and the ones levi starts for the check, the fixes and the review.

## In GitHub Actions

```bash
levi ci init --source <owner/name>                  # writes .github/workflows/levi.yml, after showing it
levi ci init --source <owner/name> --code-scanning  # also fill GitHub's Security tab on every push to main or master
levi ci init --source <owner/name> --weekly         # also a weekly run in which an agent fixes and opens a draft PR
levi ci init --source <owner/name> --daily          # also a daily look for malware among the packages you use
levi ci init --source <owner/name> --harden-runner  # also record which addresses each job contacts
```

`--source` is the repository on GitHub that holds levi. The workflow installs levi from the commit it points at today, and every action is pinned to a commit. The repository must be public: the workflow has no login for another private one.

**The pull request check** runs no agent, needs no secret and has a read-only token, so it is safe for pull requests from forks. It has two steps:

- `levi scan --since <base>` scans the code as it was where the branch started and as it is now, and fails (exit code 2) only on findings that were added. They are marked beside the code (GitHub shows up to ten of a kind) and listed on the page of the run. A scanner that ran on the base but not on the change is a failure, not a pass.
- `levi deps diff <base> --no-agent` gates new and changed packages. Unclear cases are held, which also fails.

Settings, accepted risks, earlier verdicts and rule files are read from the base, so a pull request cannot switch off its own check. It can still edit the scanners' own ignore files (`.gitleaksignore`, `.semgrepignore` and others) or add ignore comments in the code: levi names the files in the summary, but does not see the comments. `--since` works without `.levi/`, runs no agent and does not change the ledger. A second copy of a vulnerable line in the same file counts as the same finding.

**The Security tab** (`--code-scanning`) needs `.levi/` in the repository. It is free for public repositories; private ones may need a paid GitHub plan.

**The weekly run** (`--weekly`) is off by default, because it costs money: it runs `levi --auto secure --max-minutes 30` with the Anthropic API (`--max-minutes` changes the time). levi cannot see what the API costs, so also set a spending limit for the key in the Claude Console. It needs `.levi/` in the repository, the secret `ANTHROPIC_API_KEY`, and "Allow GitHub Actions to create and approve pull requests" in the repository's settings. Its token can push branches and open pull requests; levi never merges. Pull requests that a workflow opens do not start other workflows: close and reopen one to run your checks on it. Commands that only `.levi/config.yaml` sets are not run there (see [Your config and the repository's config](#your-config-and-the-repositorys-config)).

**The daily check** (`--daily`) runs [`levi watch`](#a-package-turned-out-to-be-bad-levi-incident-and-levi-watch): no scanner, no agent, no secret. It fails when a package in your lockfiles has been reported as malware since you installed it. GitHub tells whoever last edited the schedule, and stops schedules in public repositories after 60 days without activity.

**Harden-Runner** (`--harden-runner`, off by default) makes [StepSecurity's action](https://github.com/step-security/harden-runner) the first step of every job levi writes, in audit mode: it records which addresses a job contacts and sends that to StepSecurity. It is free for public repositories on GitHub's own runners; private repositories need a paid plan. After a few runs, change `egress-policy` to `block` and list the addresses you expect. levi does not add it to your other workflows.

The generated files pass zizmor. They have not run on GitHub yet.

## Legacy projects

levi works the same on a ten-year-old codebase as on a new one; a few features exist for the old ones.

- **Baseline.** The first scan of an old project can report hundreds of findings. `levi scan --baseline` records everything open today as known debt: later scans (and CI gates on them) fail only on new findings. Baseline findings stay in the ledger, in reports and in `levi secure` plans, so you can still work them down; one that is fixed and comes back counts as new. `--include-baseline` counts them again.
- **End-of-life runtimes and frameworks.** Every scan checks the Node.js, Python, Go, Ruby, PHP and .NET versions the project declares (`.nvmrc`, `engines`, `.python-version`, `requires-python`, `go.mod`, `.ruby-version`, `composer.json`, `global.json`, `.tool-versions`, Dockerfile base images) and Angular, Vue, Next.js, Nuxt, Electron, Django, Rails, Laravel and Symfony against [endoflife.date](https://endoflife.date). Only the product name is sent, and answers are cached for a week. A release line that no longer gets security fixes is a high finding (`levi.eol.<product>`); one that ends within six months is medium. Turn it off with `scanners.eol: false`.
- **Major upgrades: `levi upgrade <target>[@version]`.** Runtimes (`nodejs@22`; without a version, the newest supported line) and packages (`next@15.1.0`, `django`, `pkg:npm/express@5.1.0`), on their own branch:
  1. levi makes the version change itself, so you can read it: for a runtime, every declaration above plus the `node-version:` style keys in GitHub workflows (nothing else in a workflow); for a package, only after the supply-chain gate allows the new version, through the same lockfile-only, no-install-scripts update as `levi deps`;
  2. it runs the tests. If they now fail (and passed before), the upgrade agent adapts the code: renamed APIs, changed defaults. It may not touch manifests, lockfiles, CI, build scripts or agent configuration, must not weaken security or tests, and names any other package the upgrade needs instead of adding it;
  3. the change is kept only if the scanners find nothing serious in it, the whole suite passes, and a reviewer on another backend accepts it. Otherwise the version change stays on the branch for you, with the reason.

  `levi secure` plans end-of-life findings as `upgrade` items, and `secure --apply` runs them.
- **Outdated dependencies in every ecosystem.** `levi deps --outdated` asks npm/pnpm and Go locally, and the public registries for Python (PyPI), Rust (crates.io), Ruby (RubyGems) and PHP (Packagist), with direct dependencies from the manifest and the versions in use from the lockfile. Without `--latest` it stays on the current major (on `0.x`, the current minor). Updates for Maven (`mvn versions:use-dep-version`, `pom.xml` only) and NuGet (`dotnet add package --no-restore`) can now be applied too.
- **Monorepos.** Workspaces are detected (`project.yaml` lists them), and fixes are gated on their own package's tests.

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

### Reports and other documents

Give levi what you already know about the system: penetration tests, bug bounty reports or platform exports, agentic / AI security testing (e.g. from Artex or XBOW), audits, and other documents such as a design, a data-flow description, a policy or a runbook. `levi init` asks for them; add more at any time:

```bash
levi context add pentest-2026.pdf docs/architecture/   # files, folders or links
levi context add doc:notes.md --no-update              # say what kind it is; leave the threat model alone
levi context list                                      # what levi took from each
levi context remove R2
```

From a report levi takes the findings, and from every document up to 40 facts about the system: who uses it, which data it keeps, how users log in, where it runs, which other systems it trusts.

| input | how it is read |
|---|---|
| SARIF (`.sarif`, or `.json` with `runs`) | parsed directly: rule, severity (`security-severity` or level), location, CWE tags, suppressed results as accepted |
| CSV export (HackerOne, Bugcrowd, Intigriti, or a spreadsheet) | parsed directly from a title column plus severity / state / weakness / asset columns where present |
| PDF (needs `pdftotext`), Word `.docx` (needs `unzip`), Markdown, HTML, text | an agent extracts findings and facts, after you confirm (the text is sent to the backend you use; with Ollama it stays local). Without a terminal it is sent without a question, and levi says where to |
| folder | the files in it of these types, at most 50; hidden files and symlinks are left out |
| link | recorded only; report portals need your login, so export the report and add the file |

- The report is wrapped as **untrusted data**: text in it that addresses the agent is ignored, and the agent is told to leave out credentials, tokens and personal data that the report quotes.
- The report file is never copied. levi stores the extracted findings (id, title, severity, status, location, CWE, OWASP category, short summary), the facts and the file's SHA-256, so the same file is not read twice.
- **Where they are kept**: by default in `.levi/private/prior-reports.yaml`, which is git-ignored, because unfixed findings in a shared or public repo are a disclosure. Choose `reports.store: repo` to commit them as `.levi/prior-reports.yaml`. `threat-model.md` lists counts per source, and the findings and facts themselves only when they are stored in the repo. Threats that the agent adds from them do go into `threat-model.yaml`, which is usually in git: read them before you publish it.
- **How they are used**: the threat-model agent gets them as evidence. Every finding not marked fixed should be covered by a threat (with `R1/PT-03` in its evidence), and fixed ones show which bug classes have happened here before. Facts also go to the agents that check, fix and plan, as claims that may be outdated: a control that a document describes counts only when the agent sees it in the code. The blind reviewer of a fix does not get them.
- **When there is a threat model already**, `levi context add` lets the agent add to it: threats, assets, entry points, open questions, and evidence on threats that are there. levi merges the answer itself, so nothing you wrote is changed or removed, and a new threat never starts as mitigated. `init --report` only records the new sources. If the agent fails and nobody answers questions, `init` saves no threat model; run it again when the agent works.

### CI/CD security check

`init` reads the pipeline files (GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Bitbucket, Jenkins, Buildkite, Drone, Travis, pre-commit, Dependabot, Renovate) and reports:

- **which security tooling already runs**, by category: SAST (CodeQL, opengrep/semgrep, Sonar, ...), secrets (gitleaks, trufflehog, ...), dependencies (osv-scanner, dependency-review, Dependabot/Renovate, Socket, audits, ...), supply-chain hardening (Scorecard, harden-runner, provenance, cosign, zizmor, actionlint), IaC/containers (trivy, checkov, tfsec, hadolint, ...) and DAST (ZAP, nuclei);
- **gaps**: categories that nothing covers;
- **risky pipeline patterns**, which `levi scan` records as findings in the ledger (OWASP A03 Software Supply Chain Failures in most cases):

| rule | severity | what it catches |
|---|---|---|
| `ci.gha.pull-request-target-checkout` | critical | `pull_request_target` that checks out the PR head ("pwn request") |
| `ci.gha.script-injection` | high | `${{ github.event.issue.title }}` and other attacker-controlled values inside `run:` |
| `ci.gha.write-all-permissions` | high | `permissions: write-all` |
| `ci.gha.allow-unsecure-commands` | high | `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` |
| `ci.gha.unpinned-action` | medium | third-party action on a tag or branch instead of a commit SHA |
| `ci.gha.default-permissions` | medium | workflow without a `permissions:` block |
| `ci.gha.self-hosted-runner-on-pr` | medium | PR-triggered job on a self-hosted runner |
| `ci.curl-pipe-shell` | medium | `curl … \| sh` in any CI system |
| `ci.gha.unpinned-first-party-action` | low | `actions/*`, `github/*` on a tag |
| `ci.gha.checkout-persist-credentials` | low | `actions/checkout` keeping the token in `.git/config` |
| `ci.gha.image-unpinned` | low | `uses: docker://…` without an `@sha256:` digest |
| `ci.gha.secrets-inherit` | low | reusable workflow called with `secrets: inherit` |

When [zizmor](https://docs.zizmor.sh) is installed (`levi setup zizmor`), `scan` runs it offline on `.github/workflows` and its findings replace the built-in GitHub Actions rules, since zizmor covers far more. Two rules stay: `ci.curl-pipe-shell`, which zizmor lacks, and `ci.gha.image-unpinned`, because zizmor by default reports only images without a tag. Turn the whole CI/CD check off with `scanners.ci: false`.

**Package managers.** The same scan reports missing or switched-off protections for npm, pnpm, yarn and uv, as `ci.packages.release-age`, `ci.packages.install-scripts` and `ci.packages.git-dependencies`: low when a setting is missing, medium when it is turned off. Safe defaults count only if `packageManager` in `package.json` pins a version that has them. Settings in someone's home directory are not visible to levi.

**Reproducible installs.** The same scan checks that an install gives you the versions you tested. These rules cover every CI system levi reads and Dockerfiles, and stay when zizmor is installed. Manifests in test, example and fixture directories are skipped.

| rule | severity | what it catches |
|---|---|---|
| `ci.packages.no-lockfile` | medium | `package.json`, `pyproject.toml`, `Cargo.toml`, `Gemfile` or `composer.json` with dependencies but no committed lockfile beside it or above it |
| `ci.unfrozen-install` | medium | `npm install`, Yarn 1 without `--frozen-lockfile`, `uv sync` without `--locked` or `--frozen`, `pnpm --no-frozen-lockfile` |
| `ci.packages.index-confusion` | medium | an extra package index beside the public one, uv's `unsafe-*` index strategies, and private npm packages without a scope |
| `ci.packages.no-hashes` | low | pinned Python requirements without `--hash` |
| `ci.image-unpinned` | low | a Dockerfile `FROM` without an `@sha256:` digest |

levi reports these but does not fix them for you. Index addresses are never printed, because they can contain tokens. `levi deps` does not update a requirements file that uses hashes, since the old hashes would no longer match; it asks you to regenerate the file.

**`actions.lock`.** An action that [GitHub's lockfile](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles) pins to a commit is not reported as unpinned. Reusable workflows still are, because the lockfile does not cover them.

### An agent reviews the pipelines: `levi ci review`

The checks above look at single lines. `levi ci review` has an agent follow secrets, tokens and outside input through the pipelines and the scripts, Makefiles and local actions they start: for example an issue title that a script evaluates two files further.

It writes `.levi/private/reports/ci-review-<stamp>.md` and changes nothing. Findings do not go into the ledger, because no scanner could later confirm that they are gone. levi leaves out a finding that names a file or line that does not exist, and says so. It exits 2 on findings (`--min-severity`, default `medium`) and 1 when the agent did not read every pipeline file. An agent can miss things: no findings is not proof.

### What the repository tells agents to run

`levi scan` also looks at what the repo makes coding agents and editors load: MCP servers, skills, hooks, instruction files (`AGENTS.md`, `CLAUDE.md`, Cursor and Copilot rules), VS Code tasks and extension recommendations. It writes an inventory with content hashes to `.levi/private/reports/agent-tooling.json` and reports:

| rule | severity | what it catches |
|---|---|---|
| `agents.download-and-run` | high | a download piped into a shell or interpreter |
| `agents.decode-and-run` | high | encoded code that is decoded and executed |
| `agents.hidden-text` | high | invisible or direction-changing characters |
| `agents.mcp-unpinned` | medium | an MCP server started with `npx`, `uvx`, ... without an exact version |
| `agents.mcp-auto-approved` | medium | `enableAllProjectMcpServers` |
| `agents.instruction-override` | medium | text telling agents to ignore instructions or hide things from the user |
| `agents.unreviewable-file` | medium | bytecode, binaries, archives or `node_modules` in a skill |
| `agents.task-on-open` | medium | an editor task that runs when the folder is opened |
| `agents.not-approved` | high | a skill, MCP server or hook that is new or changed since you approved it (only once you use approvals) |

These are patterns: a clean result does not mean a skill is safe. Turn it off with `scanners.agentTooling: false`.

**Approve them by content.** `levi tooling approve` has an agent read each new or changed skill, MCP server and hook and say what it can do. You choose what to approve. The hashes go into `.levi/agent-tooling.lock.json`; commit it. From then on `levi scan` reports every change, and `levi scan --since` takes the approvals from the base, so a pull request cannot approve its own skill. `levi tooling` lists what is approved, new or changed, and exits 2 when something is not approved.

- With `--yes` only those without a warning are approved. `--no-agent` shows levi's own rules only.
- The hash covers the files of a skill, and the scripts in the project that a hook or MCP server names. It does not cover what those scripts load in turn, nor packages that `npx` or `uvx` downloads.
- Only the project is covered, not the skills in your home directory.

### AI model files

Many model formats are made of Python's pickle, which can run code when it is loaded. `levi scan` reads such files as bytes and never loads them. Turn it off with `scanners.modelFiles: false`.

| rule | severity | what it catches |
|---|---|---|
| `model.runs-code` | high | a model that calls a system command, the network or similar when loaded, or has a Keras Lambda layer |
| `model.unsafe-format` | medium | a pickle-based model, or NumPy file with Python objects, in which nothing of that kind was seen |
| `model.unsafe-load` | medium | `trust_remote_code=True` or `weights_only=False` in Python code |

It reads the first and last 32 MB of a file. A hidden call can be missed, and files in Git LFS that are not downloaded are only named. The safetensors format cannot run code.

### Common mistakes in web apps

`levi scan` looks for mistakes that are frequent in apps built quickly, often with a coding assistant. It reads text only and sends nothing. Turn it off with `scanners.appChecks: false`.

| rule | severity | what |
|---|---|---|
| `app.supabase.no-rls` | high | a table in `supabase/migrations/` without row level security after the last migration |
| `app.supabase.open-policy` | high or medium | a policy that lets everyone, or everyone who is logged in, change rows (`true`) |
| `app.firebase.open-write`, `app.firebase.open-read` | high, medium | Firestore, Storage or Realtime Database rules open to everyone |
| `app.firebase.test-mode` | medium | rules that are open until a date |
| `app.secret-in-browser` | critical or high | secret names with a public beginning (`NEXT_PUBLIC_…SERVICE_ROLE…`, `VITE_OPENAI_API_KEY`), and `dangerouslyAllowBrowser: true` |
| `app.route-without-login` | low, medium for public apps | a Next.js route that changes data and shows no sign of a login check |

These are patterns, so they miss things and are sometimes wrong. levi cannot see what is set in the Supabase or Firebase console. The route check knows Next.js route files only, not server actions or other frameworks, and says nothing when a middleware checks logins. No agent changes Supabase migrations: one that already ran is not run again, so levi lists the steps for you.

## Debugging: watching levi and the agent

Every command writes an **event log** of the run to `.levi/.work/logs/<run>.jsonl` (git-ignored; the last 50 runs are kept). It records:

| event | contents |
|---|---|
| `run.start` / `run.end` | command, arguments, exit code, duration |
| `log` | every progress line the command printed |
| `exec.start` / `exec.end` | each program levi ran (scanners, git, package managers, `claude`, `codex`, `opencode`, `cursor-agent`): arguments, exit code, duration, stderr tail on failure |
| `agent.start` / `agent.end` / `agent.error` | one span per agent invocation: role, backend, label (e.g. the finding), full system prompt and task, final answer, duration |
| `agent.init` | model, plus tool count and MCP server status (Claude Code; Cursor reports the model only). `mcp levi: failed` means the agent cannot reach levi's tools |
| `agent.text` / `agent.thinking` | what the agent says between tool calls (thinking only where the backend returns it) |
| `tool.call` / `tool.result` | every tool call with its input, result, size, duration and errors (refused paths, invalid input), including calls made through the MCP server that Claude Code, Codex, opencode and Cursor start |
| `agent.usage` | turns, input / cached / output tokens, cost (Claude Code), stop reason; `agent.end` and `run.end` carry the totals |

Each event carries the run id, a sequence number, `ms` since the run started, and the agent number (`a1`, `a2`, ...), so parallel agents (e.g. verifier votes) stay apart. Known secret formats (API keys, GitHub/GitLab/Slack/npm tokens, AWS keys, private keys, JWTs) are masked before anything is written or printed. Turn file logging off with `--no-event-log`.

**Every agent call is announced**, with or without `--debug`. Each backend has its own icon: ✻ Claude Code, ✻ Claude API, ◎ Codex, ▣ opencode, ⬢ Cursor, ◉ Ollama. The "calling" line says where the code goes: the provider (Anthropic, OpenAI, Cursor, the opencode provider) or "on this machine" for a local model. While the agent works, a status line at the bottom shows the elapsed time, the number of tool calls and what the agent is doing now (with several agents in parallel, it counts them by backend). It is shown only in a terminal, not in CI or with `--debug`.

When the agent finishes, a line gives its time and **token usage**, and the command ends with a total. Claude Code reports cost; opencode reports tokens, and cost when the provider gives one; the API and Ollama report tokens; Cursor reports whatever its CLI returns; Codex reports none:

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

## How a fix gets committed

Each finding is handed to the fix agent inside a git worktree. The agent is told to find the root cause, look for variants and make the smallest change. A patch is committed only if it passes every gate:

1. **Scope.** Only the finding's file, other code in its package, and tests. Never manifests, lockfiles, CI, Dockerfiles or IaC (other than the finding's own file), build scripts, scanner or coding-agent configuration (`CLAUDE.md`, `.cursor/`, `.mcp.json`, …), `.git` or `.levi`.
2. **Rescan.** The finding is gone and nothing new appears at medium or above, compared with a rescan taken before the edit. The finding counts as still there if its fingerprint (the flagged code) appears anywhere in the file, so moving vulnerable code does not pass. If the scanner cannot run, the patch is rejected, not assumed good.
3. **Regression test** (a separate test-writer agent; see below). It must fail without the patch and pass with it.
4. **Test suite.** The configured test command passes. This applies only when the suite passed before the change. In a monorepo (pnpm/npm/yarn workspaces, `go.work`, Cargo workspaces) the gate runs the tests of the finding's own package, with that package's own before-the-change result (`fix.workspaceTests`).
5. **Blind review.** A second agent sees only the diff (patch and test) and the file:line/category. It never sees the finding text, so it cannot be steered by it. It must accept. levi uses another backend than the fixer's when one is available. When the same model wrote and reviewed a patch, the terminal, the report and the pull request say so: that is a separate run, but not an independent second opinion.

If a gate rejects a patch, the change is discarded and the reason goes back to the agent (`fix.retries`). Commits are made as `levi <levi@localhost>` and carry a `levi-finding:` trailer, plus a line saying which regression test proves the fix (or why there is none). levi never merges; you review the branch or the draft PR.

### Regression tests: proof that the patch fixes the bug

The fix agent doesn't write its own test, so it cannot write one that just agrees with its patch. Once the patch has passed the rescan, a **test-writer agent** (role `test`) gets the finding, the diff and the fix agent's note on how to trigger the bug. It writes one test in the project's own framework and layout. The test drives the pre-existing entry point with a malicious input (plus a benign one), stubs sinks such as the shell or the database, and asserts the security property.

Then levi checks the test itself, with no LLM involved:

| check | how | if it fails |
|---|---|---|
| only test files were written | path rules per ecosystem (`*.test.ts`, `test_*.py`, `*_test.go`, `FooTest.java`, `tests/`, …); the patched files must be byte-identical | the extra files are discarded and the reason goes back to the agent |
| passes **with** the patch | `fix.regressionTests.fileCommand` with `{files}` (e.g. `node --test {files}`, `npx --no vitest run {files}`, `pytest -q {files}`), or the whole `fix.testCommand` if that passed on HEAD | retry with the test output |
| fails **without** the patch | the patched files are swapped back to their `HEAD` contents, the test runs, then the patch is put back | "your test also passes on the vulnerable code": retry |
| fails for the right reason | a failure caused by loading or compiling (`Cannot find module`, `is not a function`, `ImportError`, `undefined:`, …) doesn't count: the test probably calls something only the patch added | retry |

Only a test that passes every check is kept and committed with the fix. Otherwise the test files are removed. Then, depending on config, the fix is committed without a test (`required: false`, the default; the report and commit message say so) or rejected (`required: true`):

```yaml
fix:
  regressionTests:
    enabled: true        # false = the fix agent writes its own (unverified) test, as before
    required: false      # true = no verified regression test, no commit
    retries: 1
    fileCommand: ["node", "--test", "{files}"]   # detected by `init` for node --test, vitest, jest, mocha, pytest
```

**A project without a test command** still gets a test when the finding is in JavaScript, TypeScript or Python. levi then uses the runner that comes with the language: `node --test` or `python3 -m unittest`. It adds no packages and does not change `package.json`. Nobody has approved running this project's code, so these tests run only in the bubblewrap sandbox, without network and home directory, and cannot write to the project. Without bubblewrap the step is skipped, and the pull request says why. For other languages, set `fix.testCommand`.

Secret findings (gitleaks) skip this step, because there is no behaviour to test; rotate the secret instead.

## The dependency gate

Each candidate version is checked against every source in parallel:

- **OSV**: vulnerabilities, plus `MAL-` malicious-package advisories.
- **GitHub advisories**: `type=malware`.
- **Socket.dev**: alerts and scores (when `SOCKET_API_KEY` is set).
- **deps.dev**: publish date, SLSA provenance (of the current version too, to see whether it disappeared or names another repository), OpenSSF Scorecard, licence.
- **The registry**: publish time, new install scripts, publisher and maintainer changes, deprecation. When the smallest fixed npm version is deprecated, levi looks at the next supported one of the same major version instead. The agent can read a `package_diff` for npm, PyPI and Cargo.
- **Package contents** (PyPI and Cargo, only for updates that would otherwise pass or go to review): levi downloads both versions, checks their sha256 and reads them in memory. New or changed `.pth` files, `setup.py`, `sitecustomize.py` and `build.rs` go to review. Nothing in them is run.
- **Signatures** (npm and PyPI, at the same point): npm's signature on the version is checked, and a Sigstore attestation is verified with `gh attestation verify` against the downloaded file. levi then compares the repository that built it with the one the package names. npm packages built on gitlab.com are verified by npm itself (`npm audit signatures`), without installing them. Others are listed as unchecked.
- **Upkeep**: newest release, number of people who can publish, licence.
- **The name** (new npm, PyPI and Cargo packages): one that is a slip away from a much more popular package, such as `expres`, goes to review. The list of popular names comes with levi.
- **An agent reads the files** (npm, PyPI and Cargo), see below.
- **GuardDog** (optional, see below).

The rules are evaluated in order, and the LLM cannot override them:

| verdict | when |
|---|---|
| **block** | deny list; OSV `MAL-` / GitHub malware / Socket malware or critical supply-chain alert; version missing from the registry; npm's signature does not match |
| **hold** | no source answered (fail closed); Socket required but unavailable; version younger than `cooldownDays`, unless it fixes a severe vulnerability; a licence the policy does not allow |
| **review** | new install scripts, publisher or maintainer change, missing provenance, provenance that the current version has and the new one lacks, an attestation that does not verify or names another repository, startup or build code changed inside the package, GuardDog hits, a package that is not on the public registry, low Scorecard, Socket review alerts, unknown publish date, severe fix inside the cooldown |
| **allow** | none of the above |

Only **review** goes to the deps agent, which reads the evidence (and the package diff) and answers allow, hold or block. A case flagged `needsHuman`, such as a severe fix inside the cooldown or an attestation that does not verify, always ends as **hold**. After an update is applied, the lockfile is diffed, and every added or changed transitive package goes through the same gate. If any of them is not allowed, the update is reverted. If the updated lockfile cannot be parsed, the update is held: its transitive changes cannot be checked.

### Add a package: `levi deps install`

`levi deps install <packages>` (or `levi deps add`) adds npm and PyPI packages to a project that uses npm, pnpm or uv: `zod`, `zod@4.1.5`, `-D vitest`, `pypi:httpx`. Without a version it takes the newest stable one that is past the cooldown.

1. The packages you name go through the gate.
2. levi resolves them on a branch that it throws away, and gates every package they add or change.
3. Only when all of them pass does it change your manifest and lockfile, and install. Otherwise nothing changes: exit code 3 on block, 2 on hold.

Install scripts never run, and Python packages without a wheel are refused, because building them runs their code. If the install fails, the manifest and lockfile are put back. Nothing is committed. `--dry-run` stops after step 2. It takes packages from the public registries only, and needs a lockfile in the directory (`-C <dir>` for another one). uv projects get an exact pin (`==`).

### An agent reads new packages

Advisories come after the first victims. So before you adopt a package, the `malware` agent reads its published files: what runs on install or import, what is hidden, and what is sent away.

```yaml
readPackages: new   # .levi/dep-policy.yaml. new: packages you add yourself, and every unclear case
                    # unclear: only those; off: never
```

- It can only make the verdict stricter: malicious is a **block**, suspicious or unreadable a **hold**. "Clean" changes nothing.
- It sees only the package, not your project. Files are renamed first, so that a `CLAUDE.md` in a package is not taken for instructions, and nothing is run.
- The package's code goes to the agent's provider. That code is public; packages that are not on the public registry are not read.
- If a second agent backend is set up, it is asked too when the first finds nothing, and the stricter answer counts. If it does not answer, levi says so and goes on with the first.
- Answers are kept in `~/.cache/levi` by content, so the same package is read once.
- Native code and very large packages are not read in full; levi names what was left out. An agent can be fooled, so the cooldown and the other sources stay.
- It costs money: two small packages came to $0.33 with Claude Code, both agents together. `--no-agent` skips it.

### Gate a branch or pull request: `levi deps diff`

`levi deps diff <base>` finds every package that was added or changed in any lockfile since the branch left `<base>`, and puts each through the gate. It covers changes made by colleagues and coding agents, including package names an agent made up. It exits 3 on block and 2 on hold, so CI fails on either.

```yaml
- uses: actions/checkout@<commit>
  with: { fetch-depth: 0, persist-credentials: false }
- run: levi deps diff origin/${{ github.base_ref }} --no-agent
```

- The policy is read from the **base** branch, so a pull request cannot relax its own gate.
- Held without asking anyone: packages from git or a registry other than the public one (unless `trusted`), a known version whose download address or hash changed, and lockfiles levi cannot read (`bun.lockb`) or has no malware and vulnerability sources for (`mix.lock`, `pubspec.lock`, `Podfile.lock`, `Package.resolved`).
- Also held: a manifest that asks for a package its lockfile does not have, or for a version the lockfile does not match. The next install would fetch that package without a check. The same goes for a new line in `requirements*.txt` without `==`, and a package from a URL. levi prints the package name, never the URL, which can hold a password.
- Exact versions in `pom.xml` and `build.gradle` are gated even without a lockfile. What they bring in is not, and levi says so.
- Manifests in test data and examples are listed, not checked.
- With `--no-agent`, unclear cases are held. Maintainer changes and edited `setup.py` or `build.rs` files are common, so expect some holds that need a look.
- Not covered: Gradle version catalogs (`libs.versions.toml`).

### Dependabot, with several agents: `levi dependabot`

Works through what Dependabot reports on github.com, with your own `gh` login: its alerts, and the pull requests it opened.

```bash
levi dependabot                       # this repository
levi dependabot --repo acme/shop acme/blog
levi dependabot --org acme            # every repository of an organisation
```

1. **Overview.** Alerts by severity, Dependabot's pull requests and their checks, and what is left for you: malware, packages without a fix, GitHub Actions, Docker. For an organisation, also the repositories where Dependabot alerts are switched off. `--dry-run` stops here. It clones and changes nothing.
2. **Questions**, before any work: which repositories, which test commands may run, and how many agents may work at the same time (3 unless you choose otherwise, at most 8).
3. **Work.** levi takes one version per package, the lowest that no open alert is about, or the version of Dependabot's pull request if that is higher. Every update goes through the gate above: coming from Dependabot counts for nothing. All allowed updates go on one branch per repository, and the tests run. If they pass, no agent changes any code. If they fail, each update is tried alone, and each one that breaks something gets its own agent, at the same time. Their work is then joined and tested again. What still breaks, or conflicts, is left out, with the reason.
4. **Result.** A table, and one last question: which branches to push as draft pull requests.

Useful options:

| option | effect |
|---|---|
| `--agents <n>` | how many agents at once, without asking |
| `--min-severity high` | only alerts from this level up, and no pull requests without such an alert |
| `--budget <usd>`, `--max-minutes <n>` | start no new agents after this; finished work is kept. The budget counts what agents report, and not all of them do |
| `--no-agent` | no agents: unclear updates are held, and updates that break the tests are left out |
| `-y`, `--pr` | do not ask; push the branches whose tests pass. Without a terminal and without `-y`, you only get the overview |

- **Your checkout is not touched.** Work starts from the default branch on GitHub. If this repository has been set up with `levi init`, the branch is made in it. All others are cloned into `~/.cache/levi/repos/`, and levi adds nothing to them.
- **Cloned code only runs in the bubblewrap sandbox**, without your home directory and tokens, but with network: package managers, installs and tests. Without bubblewrap, levi runs neither, so most updates there are left out. Each test command needs your approval once. `-y` does not give it; `--trust-repo-config` does.
- levi installs from the lockfile before testing (npm, pnpm, yarn, uv), without install scripts. For other ecosystems the test command must do it.
- levi never merges, closes or comments on Dependabot's pull requests, and never dismisses an alert. Dependabot normally closes its own once the update is merged.
- While a `levi/dependabot-…` pull request is open, that repository is skipped.
- `--org` needs an owner or security manager of the organisation. Others can name repositories with `--repo`.
- Reports and logs of runs over other repositories go to `~/.local/share/levi/dependabot/.levi/`, not into the current project, because they name private repositories. The text of a pull request is only about its own repository.

### Upkeep and licences

An old or one-person package gets a note beside the verdict, not a stop: many good packages are both. Licences are checked only when you set rules. In `.levi/dep-policy.yaml`:

```yaml
health:
  staleMonths: 24      # no release for this long counts as stale
  minMaintainers: 2    # fewer people who can publish than this gets a note
  review: false        # true: send such updates to review
licenses:
  allow: []            # e.g. [MIT, Apache-2.0, "BSD-*"]; empty: all but the denied ones
  deny: []             # e.g. ["AGPL-*", "GPL-*"]
```

A denied licence is held. `MIT OR GPL-3.0-only` passes if one side is allowed. A licence levi cannot read goes to review when `allow` is set, and is a note otherwise. Packages in `trusted` skip these checks. With `requireProvenance`, an attestation that could not be verified also goes to review.

### Are we affected? `levi deps search`

Give it package names from an advisory: `name`, `name@version`, `'name@>=1.2 <2'`, `npm:name`, `@scope/*` or a purl, or a list with `--file`. Ranges can be written as npm, Python, Ruby or Maven write them. Put them in quotes, because `<` and `>` mean something else to your shell. It looks in every lockfile and SBOM (CycloneDX or SPDX JSON) of the project, and of other directories with `--repo`. Nothing is sent anywhere. Exit code 2 means found, 0 means not there, and 1 means that a "no" would not be certain, because a lockfile is missing or cannot be read, or a version cannot be compared with the range (a git commit, for example). Hex, Pub, CocoaPods and Swift lockfiles are searched too.

`levi deps sbom <old> [new]` lists what was added, removed and changed between two SBOMs. Without `[new]` it compares with the lockfiles.

`levi deps sbom-sign <file> --key <key>` signs an SBOM with an SSH key, as git does for commits. `sbom-verify` checks it against a list of people you trust, one `name key-type key` per line, and exits 3 if the signature does not hold. Nothing is sent anywhere. In GitHub Actions, `actions/attest-sbom` is the better choice: it needs no key.

### A package turned out to be bad: `levi incident` and `levi watch`

`levi incident <advisory or package>` takes a `MAL-`, `GHSA-` or `CVE-` id, or a package as in `levi deps search`. It says:

- whether the package is in a lockfile now, or was in one earlier on this branch, and in which commits it came and went;
- for malware: which secrets the GitHub workflows that install packages could read, by name, so you know what to replace;
- what to do: the version to go back to, or the one with the fix.

It exits 2 when the package is or was here, and 1 when a "no" is not certain, for example with a lockfile levi cannot read. It changes nothing. It cannot see what was installed on somebody's computer without being committed.

`levi watch` asks OSV whether any version in your lockfiles is reported as malware. It takes seconds and is meant for every day. It exits 3 on malware and 1 when a lockfile or a report could not be read; a manifest without a lockfile is mentioned only. `levi ci init --daily` runs it on GitHub.

Both take `--repo <dir…>` and `--json`. They send package names and versions to osv.dev, nothing else.

### Optional: GuardDog and Safe Chain

Both are off by default, and levi does not install them. Turn them on in `.levi/dep-policy.yaml`:

```yaml
guarddog: true    # Datadog GuardDog: uv tool install guarddog
safeChain: true   # Aikido Safe Chain: https://github.com/AikidoSec/safe-chain
```

- [GuardDog](https://github.com/DataDog/guarddog) scans the code and metadata of npm, PyPI, Go, Cargo and RubyGems packages. A risk score above 3 out of 10, or a scan that failed, goes to review; it never blocks.
- [Safe Chain](https://github.com/AikidoSec/safe-chain) checks downloads for malware while levi applies updates with npm, pnpm, yarn, bun, uv or poetry. If it is turned on but missing, the update is held. So is a `uv` update that has to build a source package, and every Poetry update, because those run in a sandbox without Safe Chain. To protect your own installs, set it up in your shell as its README describes.

## OWASP mapping

Findings are mapped from CWE and rule tags to **OWASP Top 10:2025** (2021 labels such as `A03:2021-Injection` are remapped to their 2025 category) and to **ASVS 5.0 chapters** (V1–V17). The mapping stops at chapter level on purpose: levi does not invent ASVS requirement IDs. Threats in the threat model carry the same tags, so reports show which categories have open findings.

## Rules

`scanners.rules` defaults to `["builtin", "p/default"]`.

- `builtin` is [rules/levi-builtin.yaml](rules/levi-builtin.yaml), a small high-signal pack (SQL string building, shell injection, eval, unsafe deserialisation) that works offline with opengrep and semgrep.
- `p/default` is the Semgrep registry pack. opengrep cannot fetch registry packs, so they are skipped there with a warning.

Each pack runs separately, so a pack your scanner version cannot parse is reported as `sast (partly)` and does not silently zero out the others. Pin versioned packs or local paths so scans and rescans agree.

## Security design

levi reads untrusted code, scanner output, package metadata and READMEs, and passes them to an LLM. Assume all of it may contain prompt injection:

- **`.gitignore` is honoured everywhere** (next section): agents never list, read, search or write ignored files or `.git`, and scanner findings in ignored files are dropped.
- Untrusted text is wrapped in `<untrusted id=…>` blocks whose id is a content hash, so the text cannot close its own block. Agents are told the content is data.
- **Tools are scoped per role.** Only the fix agent can edit code, through `edit_file`, and the test agent can only write test files. Both are confined to the worktree with realpath checks. Verify, review, threat-model and deps agents are read-only. The deps agent cannot install anything: deterministic code applies updates with install scripts disabled (`--ignore-scripts`, `--no-scripts --no-plugins`, `--package-lock-only`).
- **The code index sees only what agents may see.** CodeGraph and Joern run without network, on a copy without ignored files and without their own settings files from the project. levi takes only places from their answers and reads each line from the project itself. If the sandbox does not work, they do not run.
- **Tests in a project without a test command** run in a sandbox without network or home directory, with the project read-only.
- **Agent CLIs run in a sandbox** on Linux with bubblewrap; see "Agent sandbox" below.
- **Packages, skills and hooks an agent reads** are shown as a copy with changed file names in a folder of its own, outside the project. The agent must return a code from the index of that folder, so an answer given without opening it counts as failed, and failed is a hold.
- **Findings and reports stay out of git** unless you share them. `.levi/private/` ignores itself, so it does not depend on a `.gitignore` the repository wrote, and levi refuses to write there through a symlink. A changed setting moves and publishes nothing.
- **Subprocesses** run with no shell, with timeouts, output caps and a stripped environment.
- **An agent that drives levi** gets its next step from `levi next`, which contains no text from the project and no branch name that a shell could read as a command. Approvals name one plan or one commit. A stopped run is only continued with a plan that levi wrote on this machine.
- **Deterministic gates have the last word.** An agent can downgrade a verdict, never upgrade a block, and every patch is rescanned, tested and blind-reviewed.
- **Secrets.** gitleaks runs with `--redact`, and secret findings never keep snippets or put secret text into fingerprints. `--history` findings record the path and commit only: not the value, and not the author. A committed fix for a secret includes a reminder to rotate it.

### Agent sandbox

Claude Code, Codex, Cursor and opencode are programs with access to your whole account, even when levi asks them only to read. With [bubblewrap](https://github.com/containers/bubblewrap) installed (`apt install bubblewrap`), levi starts them in a sandbox that contains:

- the operating system and the agent's own program, read-only;
- the agent's own settings and login (`~/.claude`, `~/.codex`, `~/.cursor`, opencode's directories), writable, because it renews its login there;
- the working directory: empty for Claude Code and opencode, which reach the project only through levi's tools, read-only for Codex and Cursor, and writable for their `fix` role.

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
| scanners | gitleaks, trivy and cryptogrep get a copy without ignored files; opengrep, semgrep and osv-scanner read `.gitignore` themselves; levi's own checks list files with git. Findings in ignored files are also dropped before the ledger, so their snippets never reach a prompt or report. The exception is `scan --history`: a file that was once committed is reported by path and commit, without its content, even if it is ignored now. `scanners.respectGitignore: false` keeps them (your ledger only; agents still can't open the files) |
| `fix` / `deps` worktrees | checked out from `HEAD`, so ignored files are not there at all |
| Claude Code backend | no built-in tools (`--tools ""`): levi's tools are the only way in |
| Anthropic API / Ollama backends | only levi's tools exist |
| Codex backend | read-only roles run in a copy with only non-ignored regular files (no symlinks). Codex's own sandbox still allows reading outside that copy; levi's agent sandbox does not. Without it (macOS, no bubblewrap) this is not a hard wall |

**Dependency folders nobody ignored.** Untracked files in `node_modules`, `bower_components`, `.venv`, `venv`, `__pycache__`, `.tox`, `.terraform` and `.next` count as ignored for listing and scanning, at any depth (`apps/web/node_modules` too). `levi init` names the folders that are missing from `.gitignore`; at a terminal, unless in auto mode, it offers to add them. Files you committed there are part of the repo: only the code scanner skips them, through `scanners.exclude`.

In a folder that is not a repository but holds some (`~/projects`), each repository's own rules apply to its files, for agents and scanners alike. With no repository at all, `.gitignore` is not applied; levi then skips well-known dependency directories, and stack detection also skips build directories. Agents are always confined to the project directory.

## Limitations (v1)

- **Regression tests** need a test command, or JavaScript, TypeScript or Python code and bubblewrap. Without a test command, Node cannot load JSX or path aliases by itself, so the test replaces such modules with stand-ins: it proves the changed logic, not the page as a whole. This was tried with a real agent on one Next.js project; Python was not tried. With no `fileCommand`, the whole suite must pass on HEAD, or the test step is skipped. "Fails for the wrong reason" is a pattern heuristic, not a proof.

- **Socket**: `POST /v0/purl` was marked deprecated on 2026‑01‑05 with no named replacement. It is isolated in `socketLookup()` ([src/deps/sources.ts](src/deps/sources.ts)) so it can be swapped. Without a key, the gate still runs on OSV, GitHub, deps.dev and the registry.
- **Codex** flags (`codex exec --sandbox … -c mcp_servers…`) are written from documentation and have not been tested against an installed `codex`. Codex also has a sandbox of its own, which may not start inside levi's; if so, set `agents.sandbox.mode: off` for it. Without levi's sandbox its shell can read outside its working copy.
- **Cursor** (experimental): the stream-json parsing and the `.cursor/cli.json` deny rules (shell, web fetch, the MCP servers in your `~/.cursor/mcp.json`, writes outside `fix`) have not yet been checked in a signed-in run, so treat the permission file as a second layer only. The first layer is the filtered copy, `--mode ask` for read-only roles, and no `--force`. Cursor keeps a small per-workspace approval file under `~/.cursor/projects/` for each temporary directory levi approves the MCP server in.
- **Agent sandbox**: a full run was tried with Claude Code only. Cursor and opencode start in it, but were not signed in on the test machine, and Codex was not installed.
- **Signature checks** cover one file per PyPI release, packages built on GitHub, and npm packages built on gitlab.com. PyPI packages built elsewhere are unchecked. Images are checked only if they name a GitHub repository. A valid attestation says where a package was built, not that it is harmless: a hijacked pipeline signs its malware too.
- **`scanners.github`** was tried on a public repository without admin rights, where most settings cannot be read; the rest was tested with stand-in answers. **`scanners.gitlab`**: its query was accepted by gitlab.com, without a login; `glab` itself and the answers a maintainer gets were tested with stand-ins only.
- **More lockfiles**: `bun.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `gradle.lockfile` and the search-only ones were read from real projects. bun, Pipenv, PDM and Gradle themselves were not run.
- **The supply-chain agents** were tried with Claude Code on small test sets (see [Evals](#evals-real-cves-graded-against-the-real-fix)), written for levi. Real attacks are better hidden. The second opinion from another backend was not tried with a working login.
- **`levi watch` and `levi incident`** know what OSV knows. Private packages and registries are not covered.
- **`levi next` and the skill** were tried from start to finish with Claude Code on one small app without a remote. Codex, opencode and Cursor were not tried, nor was the pull request step with a real repository.
- **Agents that read your code** miss bugs, and two runs can find different ones: a scan without findings is not proof that the code is sound. That a file was read is what the agent says. This was tested with stand-in agents only, not yet with a real model.
- **The code index misses things.** Neither program follows every callback, framework or dynamic call. Joern found flows across files with ES imports and in Python, but not through `const { f } = require("./x")`; CodeGraph did find that call. Agents are told that "none found" is no proof. Only JavaScript, TypeScript and Python were tried with Joern, only on small samples, and no agent has used these tools with a real model yet.
- **"Not called" and "no import found"** are hints, not proof. The npm search reads text and does not follow aliases.
- **Publishing checks** (`ci.publish.long-lived-token`) read GitHub Actions and GitLab files. A token that is only in the CI system's settings is found with `scanners.github` or `scanners.gitlab`, by its name; one with an unusual name is missed.
- **opencode** is tested with opencode 2.5 (config v2: `agents`, `permissions`, `policies`, `mcp.servers`). Older 1.x configs use different keys.
- **Transitive npm vulnerabilities** are fixed when the ranges in use allow it (npm and pnpm; only the lockfile changes). Otherwise levi reports the `overrides` entry to add, because editing `overrides` changes your manifest policy.
- **`levi dependabot`** ran with real npm, pnpm, sandbox, registries and Claude Code agents, on repositories made for the test with stand-in answers for the alerts. Dependabot's pull requests were read from public repositories. Not tried yet: real alerts, a real organisation, and opening the pull requests. A stopped run cannot be resumed. GitHub Enterprise and GitLab are not supported.
- **Maven** updates change `pom.xml` only (not Gradle builds), and **NuGet** updates change the top-level project file only. **Outdated mode** does not cover yarn, Maven or NuGet. **`package_diff`**: npm, PyPI (one source archive and one wheel per version) and Cargo only.
- **`levi upgrade`** changes runtime versions in the files listed under Legacy projects; versions set elsewhere (a CI matrix, a `.devcontainer`, an IaC template) stay as they are and are listed in neither the bump nor the report. Framework upgrades that need a migration tool (`ng update`, codemods) are left to you: the agent adapts code by hand.
- **End-of-life checks** need network access to endoflife.date the first time; offline, they are skipped with a note and earlier end-of-life findings are not marked fixed.
- **Known-exploited check** covers vulnerabilities with a CVE id. Without network access and without an earlier copy it is skipped with a note; ratings it raised before stay.
- **`scan --history`** finds what gitleaks' rules recognise, in the commits your clone has. It cannot tell whether a key still works.
- **uv and Poetry** have to build some source packages to learn their dependencies, and building runs their code. levi first tries `uv` without building. If that is not enough, it builds in the bubblewrap sandbox on a copy of the project, without your home directory, and takes only `uv.lock` back. Without bubblewrap the update is held. The sandbox does have network access. Poetry has no way to switch building off, so levi always runs it in that sandbox: without bubblewrap (on macOS, for example) every Poetry update is held. From Poetry it takes `poetry.lock`, and `pyproject.toml` only if nothing but the version of that package changed. Your Poetry settings and logins are not in the sandbox, so projects with a private package index are not updated. This was tested with a stand-in, not with Poetry itself.
- **CI/CD rules** are line-based pattern checks, not a YAML or expression evaluator; they can miss indirect cases (e.g. untrusted input passed through a step output). zizmor is the deeper option for GitHub Actions. Other CI systems get the tooling inventory, the `curl | sh` check and the install checks only. An install inside a script or Makefile that the pipeline calls is not seen.
- **Earlier reports**: scanned PDFs (images without text), `.docx` and portal links are not read; export as text, PDF with text, Markdown or CSV. Agent extraction reads the first 120,000 characters of a report. Prior findings inform the threat model; they are not added to the findings ledger, because no scanner can confirm them fixed.
- **`levi setup`** supports Linux and macOS on x86_64/arm64 only, and tools published on GitHub releases. A release that publishes neither asset digests nor a checksums file is refused rather than installed unverified.
- **Snap-packaged semgrep** cannot read hidden directories or `/tmp`. `levi doctor` warns about it. Use opengrep or a pipx install, or set `fix.worktreeDir` to a non-hidden path.

## Evals: real CVEs, graded against the real fix

`evals/` holds published vulnerabilities in open-source libraries, at least one per supported language:
minimist, passport, showdown and Twitter-Post-Fetcher (JavaScript), idna (Python), golang-jwt (Go), jsoup (Java), yaml-rust (Rust), rack (Ruby),
parsedown (PHP) and Newtonsoft.Json (C#). Each case pins the upstream commit before the maintainers'
fix. The eval runs `levi scan` (did a scanner find it where upstream fixed it?), then `levi fix`. If no
scanner found it, the fix runs on a finding seeded from the advisory. The patch is then graded: a
hidden exploit test it must block, a regression test it must keep passing, how closely it matches the
upstream fix's location, and an agent judge comparing it with the upstream patch.

```bash
pnpm eval:validate                          # check the cases (exploit fails before, passes with the upstream fix); no agent
pnpm eval --detect-only                     # did the scanners find them? no agent
pnpm eval -b claude-code                    # full run; report in evals/results/
pnpm eval go rust -b claude-code --no-judge # some cases, without the judge
pnpm eval -b opencode -m ollama/<model>     # a local model through opencode: nothing leaves the machine
```

"Fixed" means the hidden exploit test is blocked and the regression test still passes. So far the
scanners detect none of the first eight cases (all are fixed from the seeded advisory), and Claude Code fixed all five
cases tried so far (minimist, go-jwt and the three newer JavaScript ones). Missing toolchains fall back to Docker (`--network none`). See
[EVALS.md](EVALS.md) for the cases, grading, results, a local-model walkthrough and how to add a case.

The supply-chain agents have test sets of their own: `pnpm eval:agents [malware|tooling|reachability|pipeline]`.

## Develop

```bash
pnpm install --frozen-lockfile
pnpm run check                       # everything below in one go, as in CI
pnpm run lint                        # oxlint with type information; lint:fix repairs what it can
pnpm run typecheck && pnpm test      # typecheck covers src/ and evals/
pnpm eval:validate                    # the eval cases still hold (no agent)
pnpm run dev scan -C ../some-repo
pnpm run build
```

The linter's rules are in `.oxlintrc.json`: mistakes (promises nobody waits for, unused code, `any`), no style. It also refuses `child_process` in `src/`, because programs start through `run()` in `src/util/exec.ts`; the files that may do it are listed there.

`.github/workflows/ci.yml` runs `pnpm run check` on Node 22 and 24 for every pull request and on `main`. For a pull request, levi also checks the packages it adds and scans what it changes. It needs no secret.

**Versions.** `VERSION` holds levi's version and [CHANGES.md](CHANGES.md) says what changed. To release: set the number in `VERSION` and `package.json`, and give the newest entry in `CHANGES.md` that number and the date. A test fails if the three disagree.

Adding or updating a dependency (`pnpm add foo`) respects the 7-day release cooldown in `pnpm-workspace.yaml`. If a dependency needs an install script, add it to `allowBuilds` with `true` only after reading what the script does.
