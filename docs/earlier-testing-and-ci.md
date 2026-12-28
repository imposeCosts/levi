# Earlier security testing and CI/CD

Part of the [levi README](../README.md).

## Reports and other documents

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

## CI/CD security check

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

## An agent reviews the pipelines: `levi ci review`

The checks above look at single lines. `levi ci review` has an agent follow secrets, tokens and outside input through the pipelines and the scripts, Makefiles and local actions they start: for example an issue title that a script evaluates two files further.

It writes `.levi/private/reports/ci-review-<stamp>.md` and changes nothing. Findings do not go into the ledger, because no scanner could later confirm that they are gone. levi leaves out a finding that names a file or line that does not exist, and says so. It exits 2 on findings (`--min-severity`, default `medium`) and 1 when the agent did not read every pipeline file. An agent can miss things: no findings is not proof.

## What the repository tells agents to run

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

## AI model files

Many model formats are made of Python's pickle, which can run code when it is loaded. `levi scan` reads such files as bytes and never loads them. Turn it off with `scanners.modelFiles: false`.

| rule | severity | what it catches |
|---|---|---|
| `model.runs-code` | high | a model that calls a system command, the network or similar when loaded, or has a Keras Lambda layer |
| `model.unsafe-format` | medium | a pickle-based model, or NumPy file with Python objects, in which nothing of that kind was seen |
| `model.unsafe-load` | medium | `trust_remote_code=True` or `weights_only=False` in Python code |

It reads the first and last 32 MB of a file. A hidden call can be missed, and files in Git LFS that are not downloaded are only named. The safetensors format cannot run code.

## Common mistakes in web apps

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
