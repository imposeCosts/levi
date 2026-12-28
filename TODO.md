# TODO

Tracking items from `SECURITY_REVIEW.md` (2026-12-22) plus planned hardening.
Ordered by priority; check off as they land.

## High priority

- [x] **H-1 — Close the broken-symlink write escape** (`src/util/paths.ts`, `src/tools/registry.ts`)
  `lstat` the final path component (and every component below the resolved probe) and refuse symlinks;
  open with `O_WRONLY | O_CREAT | O_NOFOLLOW` (`O_EXCL` for creates) so the kernel refuses to follow
  a symlink even if the check races. Apply to `applyEdit`, `write_test_file`, and any future write tool.
  Regression test: broken-symlink create + edit in a scratch repo (harness in `SECURITY_REVIEW.md` Appendix A).

- [x] **H-2 — Stop trusting repo-committed config for execution sinks** (`src/config/schema.ts`, `src/commands/fix.ts`, `src/commands/deps.ts`)
  Split trusted (user-level `~/.config/seccli/`) from untrusted (repo `.seccli/config.yaml`) config.
  `fix.testCommand`, `fix.regressionTests.fileCommand`, `backends.*.passEnv`, `backends.ollama.host`,
  `fix.worktreeDir`, `scanners.rules` must not run silently from repo config: require user-level config
  or an explicit confirmation showing the exact command. At minimum, print and confirm before executing.

- [x] **H-3 — Make Gate 2 line-independent** (`src/commands/fix.ts:236`)
  A finding is "still there" if the rescan reports the same `fingerprint` in the same `file`, wherever
  it moved. Keep rule+file±15 only as a fallback for findings without snippets. Fix the inverted comment
  at `fix.ts:238`. Regression test: a patch that moves a finding >15 lines must be rejected.

- [x] **H-4 — Isolate the claude-code backend from repo settings** (`src/agents/claude-code.ts`)
  Pass `--setting-sources user` (drops project + local `.claude/settings.json`, keeps user auth);
  consider `--bare`. Document that `CLAUDE.md` memory remains a soft injection channel.
  Regression test: repo `.claude/settings.json` with a `SessionStart` hook must not fire.

## Medium priority

- [x] **Agent sandboxing** — agent CLIs run in bubblewrap on Linux, without the rest of the home directory (review finding M-3)
  `src/agents/sandbox.ts`, `agents.sandbox` in user-level config; see "Agent sandbox" in the README.
- [ ] **Agent sandboxing follow-ups** — limit the network to the model's address; a sandbox on macOS; put the
  scanners in one too; keep an agent from changing its own settings (`~/.claude`, `~/.cursor`); try Codex, and signed-in Cursor and opencode runs.

- [x] **M-1 — Fail closed on unparseable after-lockfiles** (`src/deps/lockfile.ts:139-141`, `src/commands/deps.ts:196`)
  `readLockfiles` should surface parse errors; if the after-lockfile exists but fails to parse, hold the
  update instead of committing with zero transitive gating.

- [x] **M-2 — Widen the Gate 1 `PROTECTED` denylist** (`src/commands/fix.ts:42-49`)
  Add all of `.github/` (dependabot, CODEOWNERS), scanner-rule files (`.gitleaks.toml`, local rule paths),
  non-GitHub CI (`azure-pipelines.yml`, `Jenkinsfile`, `bitbucket-pipelines.yml`), `Dockerfile*`,
  IaC (`*.tf`, k8s), `.npmrc`, renovate config, `Makefile`. Or invert: allow edits only to the finding's
  file(s) plus test files.

- [x] **M-4 — Wrap remaining untrusted prompt text** (`src/agents/prompts.ts:77-87,172,259-261`)
  `threatContext` (committed `threat-model.yaml` / `project.yaml`), gate `feedback`, and
  `depsPrompt` candidate/signals go into prompts raw. Wrap them in `wrapUntrusted` like the rest.

- [x] **M-5 — Tighten `SENSITIVE_ENV`** (`src/util/exec.ts:9-25`)
  Add `CURSOR_`, generic `*_API_KEY`, `SSH_AUTH_SOCK`, `GOOGLE_APPLICATION_CREDENTIALS`, `AWS_PROFILE`,
  `AWS_CONFIG_FILE`, registry tokens; consider default-deny for `/(API[_-]?KEY|CREDENTIAL|AUTH|PASSPHRASE|COOKIE)$/i`.

- [x] **M-6 — Harden `seccli setup` downloads** (`src/setup/tools.ts`)
  Timeout + size cap on `download()`; reject `tag_name` with characters outside `[A-Za-z0-9._-]` before
  using it in any path; verify tar members are regular files (not symlinks) before extract/chmod.

## Low priority / bugs

- [ ] **L-1** `fromScore(NaN)` → return `"medium"` (or route through `LEVEL_ALIASES`) instead of `"info"` (`src/scanners/normalize.ts:37-43`).
- [x] **L-2** Suppressions with unparseable `expires` should expire (fail closed) + warn (`src/triage/ledger.ts:59`).
- [ ] **L-3** Wrap `readJson`'s `JSON.parse` so one malformed SARIF doesn't kill the whole scan (`src/scanners/run.ts:23-27`).
- [ ] **L-4** `isDirectNpmDependency`: use `Object.hasOwn(d, name)` instead of `name in d` (`src/deps/candidates.ts:110`).
- [ ] **L-5** Validate `c.version` against a PEP 440-ish regex before writing into `requirements*.txt` (`src/deps/apply.ts:75`).
- [ ] **L-6** `mergeScan`: preserve `absorbed` history on merge (`src/triage/ledger.ts:144`).
- [ ] **L-7** Handle corrupt ledger/state JSON with a clear error + recovery hint (`src/config/state.ts:135-138`).
- [x] **L-8** `confine()`: don't reject legitimate `..`-prefixed names; check `rel === ".." || rel.startsWith(".." + sep)` (`src/util/paths.ts:18`).
- [ ] **L-9** `read_file`: return a clear "is a directory" message instead of `EISDIR` (`src/tools/registry.ts:97-98`).
- [ ] **L-10** `package_diff`: validate name/from/to as package-name + semver (`src/tools/registry.ts:272`).
- [ ] **L-11** `search_code`: reject pathspec magic (leading `:`) (`src/tools/registry.ts:156-160`).
- [ ] **L-12** URL-encode package names in registry lookups (packagist/composer).
- [ ] **L-13** `dedupe`: bucket by file/packageName to avoid O(n²) on large scans (`src/scanners/normalize.ts:307-335`).
- [ ] **L-14** Add `xoxe-`, generic `Bearer` secret patterns; raise/remove `redactDeep` depth cap (`src/util/events.ts:291-316`).

## Planned features

- [ ] **Submodules in worktrees** — levi's worktrees have empty git submodules, so tests that need them fail and the test gate switches itself off. Populate them from the main checkout's already-fetched modules (no network: `.gitmodules` URLs are repository-controlled).
- [ ] **Fix agent edits the gating tests** — the fix agent may change existing test files (in every Claude Code eval case on 2026-12-23 it edited the eval's regression test). Allow new test files, but refuse edits to tests that exist on HEAD, or run the HEAD versions as the gate.

- [x] **Autopilot** — `levi secure --apply`: plan → one branch → fixes, CI hardening, dependency updates, upgrades → rescan → before/after report; `--budget`, `--max-minutes`, `--resume`, `--only`, `--pr`.
- [x] **Agent routing** — levi picks the backend per role (deep/light tiers, review on another backend, spread votes, fallback); user-level config and trust for repo settings that run commands.
- [x] **A model per finding** (0.3.0) — easy fixes start light, a rejected attempt goes to the strong model, every attempt is recorded; `agents.routing: on | off`.
  - [ ] Start tests for hard findings on the light model too: the strong one cost 19% more in the comparison and improved nothing.
  - [ ] More easy eval cases (cookie flags, framing header), in more languages, before the list of easy findings grows.
  - [ ] A local decision model for unclear findings. It may only choose a stronger model than the rules, and stays only if it beats them.
- [x] **Security context pack** — `levi context`: SECURITY_CONTEXT.md, AGENTS.md/CLAUDE.md section, Mermaid data flow, SECURITY.md draft, SBOM.
- [x] **Legacy support** — `scan --baseline`, end-of-life findings (endoflife.date), `levi upgrade`, outdated checks for PyPI/crates.io/RubyGems/Packagist, Maven/NuGet apply, monorepo per-package tests.
- [ ] **Upgrade follow-ups** — runtime versions in CI matrices, `.devcontainer` and IaC; framework migration tools (`ng update`, codemods) run in a sandbox; `package_diff` beyond npm, PyPI and Cargo.
- [ ] **Autopilot follow-ups** — per-item cost in the report; parallel items in separate worktrees; Gradle updates; yarn outdated.

- [x] **Supply-chain gaps** — from the comparison with four guides in `docs/supply-chain-landscape.md` (gap numbers in brackets):
  - [x] Package search [6]: "are we affected by package X?" across lockfiles and SBOMs; compare two SBOMs.
  - [x] Dependency health and licence [8]: stale or single-maintainer packages, licence policy, publisher changes beyond npm.
  - [x] Publishing checks [9]: trusted publishing, long-lived registry tokens, releases you did not make.
  - [x] Progress measures [12]: time to fix, dependency freshness, SBOM coverage.
  - [x] Verify signatures and provenance [7], not only that an attestation exists.
  - [x] Scan built images [5]: `trivy image`, besides the Dockerfile checks.
  - [x] Repository controls [11]: required reviews and access, beyond gh-secure.
  - [x] Recommend existing tools by name for build isolation [10] and for monitoring between runs [13], rather than build them.
- [x] **GitHub Actions and guided use** — `levi ci init`, `scan --since`, `scan --sarif`, `levi go`, app checks, `status`, `undo`, `hook`, `editor`.
- [ ] **GitHub Actions and guided use: leftovers**
  - [ ] Run the generated workflows on GitHub, with a pull request from a fork; open and close a real pull request.
  - [ ] `levi go` with a real agent, and with somebody who has never used a scanner.
  - [ ] Route checks beyond Next.js; server actions.
  - [ ] A cost estimate for agents that report none, so that `--budget` works with them.
- [ ] **Agent skills and MCP servers** — from "Still open" in `docs/supply-chain-landscape.md`, in suggested order:
  - [x] Approve by content: `levi tooling approve`.
  - [ ] Look beyond the project: skills and MCP servers in the home directory, on request.
  - [ ] Known indicators: check skills against hosts and file hashes from published research.
  - [ ] Second opinion: optionally run SkillSpector or Cisco skill-scanner. A finding blocks; a clean result never approves.
- [x] **Agents that run levi** — `levi next`, `--approve`, one skill for Claude Code, Codex and opencode.
- [ ] **Agents that run levi: leftovers**
  - [ ] Try the skill with Codex, opencode and Cursor, and the pull request step with a real repository.
  - [ ] A cost limit for the check itself, not only for the fixes.
- [x] **Supply-chain agents** — `malware`, `tooling`, `reachability`, `pipeline`; `levi incident`, `levi watch`, model files.
- [ ] **Supply-chain agents: leftovers**
  - [ ] Larger test sets, with cases by somebody else, and a run with a second backend.
  - [ ] Follow what an approved script loads, beyond the first file.
- [x] **Supply-chain follow-ups**
  - [x] Read more lockfiles: `bun.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `gradle.lockfile`; four more are searched only.
  - [x] `levi deps diff`: a manifest that changed without its lockfile, and requirements that are not pinned.
  - [x] Attestations of GitLab builds (npm) and of container images; sign the SBOM.
  - [x] Version ranges in `levi deps search`.
  - [x] Package-manager settings in the home directory, on request.
  - [x] Publishing tokens set only in the CI system's settings; repository settings on GitLab.
  - [x] `uv lock`: no builds, or builds in a sandbox.
  - [x] Is the vulnerable code used? Calls for Go, imports for npm.
- [x] **Dependabot with several agents** — `levi dependabot`: alerts and pull requests, per repository or organisation.
- [ ] **Dependabot leftovers**
  - [ ] Try with real alerts, a real organisation, and a real draft pull request.
  - [ ] Resume a stopped run.
  - [ ] Updates of GitHub Actions and Docker images.
  - [ ] GitLab and GitHub Enterprise.
- [ ] **Supply-chain leftovers** — small, none urgent:
  - [x] Poetry may build source packages, which runs their code: sandboxed like `uv`.
  - [ ] Attestations of PyPI packages that were not built on GitHub.
  - [ ] Gradle version catalogs (`libs.versions.toml`) in `levi deps diff`.
  - [ ] Calls or imports for Python and other languages.
- [ ] **Try with the real tool** — so far tested with stand-ins only, or in part: GuardDog, Safe Chain, gh-secure, `gitleaks git`, `scanners.github` with admin rights, `scanners.gitlab` with `glab` and the Maintainer role, Poetry in the sandbox, bun, Pipenv, PDM and Gradle, `actions.lock`, and the agent and interview steps of the exposure check.
- [ ] **Compare with more guides** — NIST SSDF, SLSA, OWASP's CI/CD list, and the developer and supplier parts of the CISA series.

- [ ] **User-defined MCP servers** — let users configure additional MCP servers for agents
  Allow extra MCP servers (command/args/env, or URL) to be declared in **user-level** config and honored
  when building the agent MCP config (`src/agents/mcp-config.ts`, `src/config/schema.ts`). The trust
  controls are part of the feature, not an afterthought:
  - Repo-committed config must never add servers — each server command is an execution sink (ties into
    H-2). If a repo config ever proposes one, require explicit confirmation showing the exact command.
  - Map each server's tools onto agent roles (extend the role→tool mapping in `src/tools/registry.ts`
    and the gating in `src/mcp/server.ts`); third-party tool results are untrusted → wrap in
    `wrapUntrusted` before they reach a model.
  - Keep per-backend isolation intact: claude-code `--strict-mcp-config`, cursor's deny of other servers
    (`otherMcpServers()` in `src/agents/cursor.ts`), codex `-c` overrides. User-added servers are
    explicitly approved; repo `.mcp.json` / `.cursor/` stay ignored or moved aside.
  - Surface it: a `seccli mcp list` (or a doctor check) showing which servers each role sees.

- [ ] **New agent roles/tools** — extend the role and tool registry
  Add roles or tools to the registry (`src/tools/registry.ts` `Role` enum + `TOOLS`, MCP gating in
  `src/mcp/server.ts`). Candidates: an `audit` role for multi-file, whole-module traces (beyond the
  one-finding-per-run model); a `ci` role that reviews pipeline changes; read-only tools like
  `git_history` (log/blame for a file); call graphs are done (`callers`, `impact`). Pattern to follow for each addition:
  define the role → assign tools via `roles:` → set `builtinEquivalent` where a backend has a native
  equivalent → expose per backend (claude-code allow/deny lists, codex sandbox mode, cursor permissions,
  opencode/anthropic/ollama tool routing) → add role-scoping tests proving the new tools are invisible
  to every other role.