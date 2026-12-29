# Limitations

Part of the [levi README](../README.md).

## Scanners and checks

- **`scanners.github`** was tried on a public repository without admin rights, where most settings cannot be read; the rest was tested with stand-in answers. **`scanners.gitlab`**: its query was accepted by gitlab.com, without a login; `glab` itself and the answers a maintainer gets were tested with stand-ins only.
- **Agents that read your code** miss bugs, and two runs can find different ones: a scan without findings is not proof that the code is sound. That a file was read is what the agent says. This was tested with stand-in agents only, not yet with a real model.
- **"Not called" and "no import found"** are hints, not proof. The npm search reads text and does not follow aliases.
- **End-of-life checks** need network access to endoflife.date the first time; offline, they are skipped with a note and earlier end-of-life findings are not marked fixed.
- **Known-exploited check** covers vulnerabilities with a CVE id. Without network access and without an earlier copy it is skipped with a note; ratings it raised before stay.
- **`scan --history`** finds what gitleaks' rules recognise, in the commits your clone has. It cannot tell whether a key still works.

## CI/CD and reports

- **Publishing checks** (`ci.publish.long-lived-token`) read GitHub Actions and GitLab files. A token that is only in the CI system's settings is found with `scanners.github` or `scanners.gitlab`, by its name; one with an unusual name is missed.
- **CI/CD rules** are line-based pattern checks, not a YAML or expression evaluator; they can miss indirect cases (e.g. untrusted input passed through a step output). zizmor is the deeper option for GitHub Actions. Other CI systems get the tooling inventory, the `curl | sh` check and the install checks only. An install inside a script or Makefile that the pipeline calls is not seen.
- **Earlier reports**: scanned PDFs (images without text), `.docx` and portal links are not read; export as text, PDF with text, Markdown or CSV. Agent extraction reads the first 120,000 characters of a report. Prior findings inform the threat model; they are not added to the findings ledger, because no scanner can confirm them fixed.

## Dependencies and supply chain

- **Socket**: `POST /v0/purl` was marked deprecated on 2026‑01‑05 with no named replacement. It is isolated in `socketLookup()` ([src/deps/sources.ts](../src/deps/sources.ts)) so it can be swapped. Without a key, the gate still runs on OSV, GitHub, deps.dev and the registry.
- **Signature checks** cover one file per PyPI release, packages built on GitHub, and npm packages built on gitlab.com. PyPI packages built elsewhere are unchecked. Images are checked only if they name a GitHub repository. A valid attestation says where a package was built, not that it is harmless: a hijacked pipeline signs its malware too.
- **More lockfiles**: `bun.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `gradle.lockfile` and the search-only ones were read from real projects. bun, Pipenv, PDM and Gradle themselves were not run.
- **The supply-chain agents** were tried with Claude Code on small test sets (see [Evals](../EVALS.md#the-supply-chain-agents)), written for levi. Real attacks are better hidden. The second opinion from another backend was not tried with a working login.
- **`levi watch` and `levi incident`** know what OSV knows. Private packages and registries are not covered.
- **Transitive npm vulnerabilities** are fixed when the ranges in use allow it (npm and pnpm; only the lockfile changes). Otherwise levi reports the `overrides` entry to add, because editing `overrides` changes your manifest policy.
- **`levi dependabot`** ran with real npm, pnpm, sandbox, registries and Claude Code agents, on repositories made for the test with stand-in answers for the alerts. Dependabot's pull requests were read from public repositories. Not tried yet: real alerts, a real organisation, and opening the pull requests. A stopped run cannot be resumed. GitHub Enterprise and GitLab are not supported.
- **Maven** updates change `pom.xml` only (not Gradle builds), and **NuGet** updates change the top-level project file only. **Outdated mode** does not cover yarn, Maven or NuGet. **`package_diff`**: npm, PyPI (one source archive and one wheel per version) and Cargo only.
- **`levi upgrade`** changes runtime versions in the files listed under [Legacy projects](legacy.md); versions set elsewhere (a CI matrix, a `.devcontainer`, an IaC template) stay as they are and are listed in neither the bump nor the report. Framework upgrades that need a migration tool (`ng update`, codemods) are left to you: the agent adapts code by hand.
- **uv and Poetry** have to build some source packages to learn their dependencies, and building runs their code. levi first tries `uv` without building. If that is not enough, it builds in the bubblewrap sandbox on a copy of the project, without your home directory, and takes only `uv.lock` back. Without bubblewrap the update is held. The sandbox does have network access. Poetry has no way to switch building off, so levi always runs it in that sandbox: without bubblewrap (on macOS, for example) every Poetry update is held. From Poetry it takes `poetry.lock`, and `pyproject.toml` only if nothing but the version of that package changed. Your Poetry settings and logins are not in the sandbox, so projects with a private package index are not updated. This was tested with a stand-in, not with Poetry itself.

## Agents, backends and fixes

- **Regression tests** need a test command, or JavaScript, TypeScript or Python code and bubblewrap. Without a test command, Node cannot load JSX or path aliases by itself, so the test replaces such modules with stand-ins: it proves the changed logic, not the page as a whole. This was tried with a real agent on one Next.js project; Python was not tried. With no `fileCommand`, the whole suite must pass on HEAD, or the test step is skipped. "Fails for the wrong reason" is a pattern heuristic, not a proof.
- **Codex and Grok have not been used with a real login or model yet.** They were tested with Codex 0.178.0 and Grok 1.0.118, over ACP and with their command line, with levi's sandbox on and off, and with a scripted model that called every forbidden tool: shell, file reading and writing, and MCP servers from the project and from the user's own settings. None of it worked, and levi's own tools did. Not known: how well they fix, what they cost, and whether Grok can renew an expired login while levi runs it. When Codex or Grok gets new tools of its own, levi's list for Codex has to be extended; Grok's names what is allowed.
- **Codex** still offers its model four harmless tools that cannot be switched off (listing and reading MCP resources, and asking the user).
- **Cursor** (experimental): the stream-json parsing and the `.cursor/cli.json` deny rules (shell, web fetch, the MCP servers in your `~/.cursor/mcp.json`, writes outside `fix`) have not yet been checked in a signed-in run, so treat the permission file as a second layer only. The first layer is the filtered copy, `--mode ask` for read-only roles, and no `--force`. Cursor keeps a small per-workspace approval file under `~/.cursor/projects/` for each temporary directory levi approves the MCP server in.
- **ACP**: the default for Claude Code, Codex, opencode and Grok, with their command line as the backup (`backends.transport: cli` uses only that). In a small live test Claude Code was told to read an ignored `.env`, run a command, write a file and call the project's own MCP server; it could do none of these, with the sandbox on and off. The same held for the real opencode with a scripted model that called the forbidden tools anyway, and it got nothing with a real one (Qwen4 35B on a local server) either. With Claude Code, one eval run each way over five cases fixed all five both ways; ACP cost $2.24 and the command line $2.38, but only because one case needed a second attempt there. In the other four ACP cost 8 to 14% more. opencode with that local model fixed two of two cases over ACP; it was not compared with its command line. When a provider refuses a request (HTTP 403), opencode over ACP only says "authentication required"; `backends.transport: cli` shows the reason.
- **Agent sandbox**: a full run was tried with Claude Code only. Codex and Grok were tried in it with a scripted model. Cursor and opencode start in it, but were not signed in on the test machine.
- **`levi next` and the skill** were tried from start to finish with Claude Code on one small app without a remote. Codex, opencode, Cursor and Grok were not tried, nor was the pull request step with a real repository.
- **The code index misses things.** Neither program follows every callback, framework or dynamic call. Joern found flows across files with ES imports and in Python, but not through `const { f } = require("./x")`; CodeGraph did find that call. Agents are told that "none found" is no proof. Only JavaScript, TypeScript and Python were tried with Joern, only on small samples, and no agent has used these tools with a real model yet.
- **opencode** is tested with opencode 2.5 (config v2: `agents`, `permissions`, `policies`, `mcp.servers`). Older 1.x configs use different keys.

## Platforms and setup

- **`levi setup`** supports Linux and macOS on x86_64/arm64 only, and tools published on GitHub releases. A release that publishes neither asset digests nor a checksums file is refused rather than installed unverified.
- **Snap-packaged semgrep** cannot read hidden directories or `/tmp`. `levi doctor` warns about it. Use opengrep or a pipx install, or set `fix.worktreeDir` to a non-hidden path.

What the agent sandbox does not stop is in the README, under [Agent sandbox](../README.md#agent-sandbox).
