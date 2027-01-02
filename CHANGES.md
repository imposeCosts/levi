# Changes

Newest first. Versions follow [semantic versioning](https://semver.org); before 1.0, a minor version may change behaviour, and such changes are listed under "Changed".

## Unreleased

### Added

- **`levi update`** brings the scanners, YARA rules and GuardDog that levi installed up to date, with the cooldown and checks of `levi setup`, and pulls git checkouts with rules that your own `scanners.rules` names. Before `scan`, `secure`, `go` and `deps` levi offers this when the last update was 7 days ago (`updates.remindDays` in your own config; 0 switches it off). Without a terminal it says so in one line.
- `levi setup` at a terminal lets you tick what to install. The usual tools start ticked; Joern, GuardDog and the Trail of Bits skills start unticked. `-y`, `--dry-run` and named tools work as before.
- **Vulnerabilities and fixes tried in a real browser.** Set `browser.start` in `.levi/config.yaml` to the command that starts your app. A new `browser` agent then writes an exploit and a normal use of the same page, and levi carries both out in Chrome or Chromium. `levi fix` commits a patch only when an exploit that worked before now fails and the page still works. `levi validate` tries open findings, and `levi scan` new ones of high severity. Off by default; needs Linux with bubblewrap. [How it works](docs/fix-gates.md#in-a-real-browser). So far tested with a small demo app and scripted agents, not yet with a real model or a larger app.
- `levi setup guarddog` installs GuardDog with uv: versions past the cooldown, ready-made builds only.
- `levi doctor` shows when levi last updated.
- **YARA scan of package files.** Before a new or updated npm, PyPI or Cargo package is let through, its files are checked against the [YARA Forge](https://github.com/YARAHQ/yara-forge) core rules for known malware, compiled files too, which no agent can read. A match is held for a person. `levi setup` installs `yara-x` and `yara-rules`; `yara: on`, `auto` (default: when installed) or `off` in `.levi/dep-policy.yaml`. See [the dependency gate](docs/dependency-gate.md#yara-known-malware-in-the-files).
- **Another agent attacks the patch.** For high and critical findings it looks for a way around the fix, in the browser or with a test. One that works sends the patch back. One it only suspects is in your local report. Turn it off with `fix.attack: off`; it costs about one more run of a strong model per fix. [How it works](docs/fix-gates.md#an-attack-on-the-patch).

- **A CVSS 3.1 score for each vulnerability, for your project.** The base comes from the advisory, from the agent that confirmed the finding, or is an estimate; who can reach it and how much its data matters come from the project profile and threat model. In reports, pull requests (base only), `--json` and SARIF. It changes no severity and no exit code. [How it works](docs/scanning.md#cvss).
- **`levi triage <file>`** checks the findings of another scanner, a pentest or a bug bounty export like levi's own. Those that name a place in your code go into the ledger; the rest is listed. [How it works](docs/scanning.md#findings-from-other-tools-levi-triage).
- `levi init` shows the agent past security fixes from the git log, and with `gh` the advisories your repository published. It asks once more about entry points that no threat names.
- **`levi scan --focus <path or words>`**: agents read only that place, or what has to do with those words. [How it works](docs/scanning.md#agents-read-your-code).
- Agents that read your code say how sure they are, and also report what they could not settle. A guess does not fail the scan until it was checked.
- The second reading goes by entry point, across directories, when the threat model lists the files of each.

### Changed

- **Confirmed findings are rated by what an attack needs**: conditions, a login, access to the machine. A finding can go down one step, and being on the internet no longer makes a high finding critical once it was checked. **A scan that fails today can pass after this**, when `--min-severity` is above the new rating. [How it works](docs/scanning.md#verification).
- **A false positive needs a reason.** The agent that checks a finding must name the line that stops the attack, or an exclusion from a fixed list, and levi checks that the line exists. Closing a high or critical finding takes two agents. So fewer findings are closed by mistake, and more stay open for you to look at.
- **`levi scan` checks up to 60 findings**, three at a time, instead of 25 one by one (`triage.maxVerify`), and the report says how many are still unchecked. This costs more on a first scan.
- Agents that check findings are told which entry points exist and who can reach them, and no longer dismiss a missing limit on logins or one-time codes, which the agents that read your code are asked to look for.
- **GuardDog runs when it is installed** (`guarddog: auto`, the new default; `true` also reviews what it could not scan, `false` switches it off). For npm, PyPI and Cargo it now scans the file that levi downloaded and checked: its own download fails on some systems. Only scores above 5 count, not above 3, and for an update only what the version in use did not already have.

### Removed

- **Estimates from a local decision model** (`decisions.*`, `pnpm eval:decisions`). They decided nothing, and in our test on 60 CVEs the suggested model told vulnerable code from fixed code no better than chance (AUROC 0.50). It ranked real fixes above wrong ones (0.81), but only wrong ones that are easy to spot.
- **The Cryptogrep scanner** (`scanners.cryptogrep`). To list where your code uses cryptography, run [cryptogrep](https://github.com/trailofbits/cryptogrep) yourself.
- Settings for either in a config file are ignored, and saved findings still load. The next scan marks open Cryptogrep findings as accepted, with a note that they were not fixed, because nothing can check them any more.

## 0.5.0 (2026-12-30)

### Added

- **More rules for code scanning.** All are optional: `levi setup opengrep-rules`, whose licence limits selling, `levi setup trailofbits-rules`, the rules of Trail of Bits (AGPL 3.0), and `levi setup --semgrep-rules`, Semgrep's own rules, for internal use only. See [Rules](README.md#rules).
- **87 rules of levi's own from the OWASP cheat sheets**, for JavaScript, TypeScript and Python, with a few for PHP: NoSQL, LDAP, XPath and template injection, cross-site scripting, path traversal, server-side request forgery, open redirects, CORS, login cookies, JWTs, TLS, password hashing, XML entities, deserialisation, prototype pollution, mass assignment and uploads; unsafe settings and open views in Django, Django REST framework, FastAPI, Express and Next.js; unsafe HTML and links in React; and secrets and stack traces that leak. [Rule coverage](docs/rule-coverage.md) says what is done with each of the 146 sheets.
- **JavaScript in PHP files is scanned**, too, with all configured rules. Findings name the PHP file and its line.
- **`levi deps` uses Trail of Bits' skills** when they are installed (`levi setup --trailofbits-skills`): the agent that judges unclear updates first reads `supply-chain-risk-auditor`, and can read the others.
- The [Opengrep skill](https://github.com/opengrep/skills), as guidance for levi's agents.

### Changed

- **`p/default` now also runs with opengrep**, which skipped it before. Expect new findings, and more work for the agents that verify them, on the next scan; `levi scan --baseline` records them as known. levi downloads the pack from semgrep.dev once a week. Without a copy and offline, the scan is reported as partly done and marks no code finding as fixed.
- **Code scanning skips the top-level `docs/` folder.** Secrets in it are still found. To scan it, set `scanners.exclude` without `"/docs"`.
- A finding stays open when its rule pack is not installed on the machine that scans.
- Reports of the same rule from several packs count once, as do pipeline checks that zizmor makes, too. Secrets found by community rules are treated as such: their text is not kept.

## 0.4.0 (2026-12-30)

### Added

- **Google Antigravity as a backend** (`-b antigravity`, `backends.antigravity`), over the Agent Client Protocol (`agy acp`) with its print mode as the backup. It has none of its own tools for files, commands or the web, and gets a temporary home directory, because Antigravity otherwise starts the MCP servers and hooks from your own settings. It needs Antigravity CLI 1.6.6, and levi uses it only when you choose it.
- `agents.lockdown`, and a line about it in `levi doctor`.

### Added

- `levi scan` has a second agent read each file again for what the first one missed, and merges the results. On by default: reading your code takes about twice as long and costs twice as much as before. `--passes 1` or `triage.hunt.passes: 1` reads once.

### Changed

- **Agents keep their own tools by default.** Claude Code, Codex, opencode and Cursor now have their file, shell and web tools next to levi's, but only in the sandbox: ignored files such as `.env`, `.git`, `~/.ssh`, `~/.aws` and the keys of your MCP servers are not there. Without a sandbox they get only levi's tools, as before. `agents.lockdown: true` brings the old behaviour back; set it for code you do not trust. See [Agent lockdown](README.md#agent-lockdown).
- The anonymous usage report to a configured Tariff now has a random hash, made new each time levi starts and never stored. It tells runs apart, but cannot link them to each other or to you.
- When Tariff is over its rate limit or busy, levi waits as it asks and tries again, and no longer treats it as down.
- `tariff_get` can read one section of a long document, such as an OWASP Cheat Sheet.
- The fix and review agents look up the finding's OWASP Cheat Sheet when a Tariff is configured.
- Agents that read your code now also look for protections that are missing: limits on attempts, unguessable values, ownership checks.
- Agents look harder at filters that take out characters, and read files with one earlier.

### Fixed

- opencode sometimes got its task before levi's tools were there, and answered without having read anything. levi now waits for them.
- The log of a run showed only the folder of a command that opencode ran, not the command.

## 0.3.0 (2026-12-28)

### Added

- A model per finding, for `levi fix` and the code fixes of `levi secure`. Easy findings, such as cookie flags, start on the light model; the strong one takes over when a check rejects the result. Plain code decides, and says why.
- `agents.routing: on | off` switches it. Your own setting wins over a project's.
- `levi doctor --routing`: which model solved how many fixes in this project, what stopped it and what an attempt cost. The record is `.levi/private/routing.jsonl`, on your machine only, without code, paths or finding text.
- **Grok as a backend** (`-b grok`, `backends.grok`), over the Agent Client Protocol with `grok -p` as the backup. It has none of its own tools and gets a temporary home directory, because Grok otherwise starts the MCP servers and hooks from your Claude Code and Cursor settings. levi uses it only when you choose it. `cursor` stays as it is, although the Cursor app is now called Grok Build.
- Three eval cases (passport, showdown, Twitter-Post-Fetcher), and `pnpm eval --routing on|off` to compare.
- Two outside benchmarks as evals: `pnpm eval:patcheval` (PatchEval-Verified, 230 CVEs) and `pnpm eval:cwe-bench` (CWE-bench v2, 100 audit tasks, through Harbor). See [EVALS.md](EVALS.md#outside-benchmarks).
- Optional estimates from a small decision model on your own CPU: how likely a finding is real, which files look riskiest and, in the pull request, how likely a fix is complete. They are uncalibrated and decide nothing. Off by default (`decisions.enabled`, only in your own config). `pnpm eval:decisions` measures a model.

### Changed

- The README is much shorter and starts with a quick start. It keeps the install, the main commands, the config, what is sent where and the security design. The rest moved to `docs/*.md`, linked from the README: all commands and exit codes, scanning, `levi secure`, pull requests, backends, optional tools, editor and commit hook, legacy projects, all limitations, the architecture, GitHub Actions, earlier security testing and CI/CD, debugging, how a fix gets committed, and the dependency gate. Working on levi itself is in `CONTRIBUTING.md`.
- **levi talks to Claude Code and opencode over the Agent Client Protocol.** When that cannot start, for example with a `claude` older than 2.1.327, it uses their command line as before and says so. `backends.transport: cli` uses only the command line. Five eval cases with Claude Code were fixed both ways at a similar cost ([docs/limitations.md](docs/limitations.md#agents-backends-and-fixes)).
- **Codex runs over the Agent Client Protocol**, with `codex exec` as the backup. It no longer has a shell or other tools of its own, and no longer gets a copy of the project: it reads and edits through levi's tools only, as Claude Code does. levi now needs Codex 0.178.0 or newer, and reports its tokens.
- levi switches off the MCP servers in your own Codex settings while it runs Codex. Before, they were available to it.
- **Routing is on by default.** In a small comparison with Claude Code, easy cases cost 20% less with it and hard cases 19% more, and every run fixed the vulnerability ([EVALS.md](EVALS.md#results-so-far)). `agents.routing: off` brings back the behaviour of 0.2.0.
- Tests for hard findings (login, access control, cryptography, race conditions, deserialization, critical severity) are written by the strong model.
- A review by the same program counts as a second model when both models are known and differ, for example a fix by `sonnet` reviewed by `opus`.
- The eval runner saves its results after every case, so a stopped run keeps them.

### Fixed

- The dependency gate held updates with "provenance disappeared" when deps.dev did not know the attestation of a new version yet. An attestation that levi verified itself now counts, if it names the same repository as that of the version in use.
- An agent that reads the code and copied a line without escaping its quotes lost every finding of that batch, and the log said only `[`. levi now keeps the findings that are still valid, asks once for a corrected answer and says what went wrong. The files count as read only when the corrected answer is valid and leaves no finding out; otherwise the next scan reads them again.
- On Node 22, a very long path for temporary files made the agent sandbox listen on a shortened path. levi now refuses such a path and says so.
- An agent that had used up its usage answered with a notice like "You've hit your 5-hour limit · resets …" as if it were the answer, and every finding was recorded as `not_fixable — agent made no changes`. levi reads these notices from Claude Code, Codex, Cursor and opencode (and the APIs' 429s and credits messages) as a rate limit now: it switches to another agent, and when no agent can run, `levi fix` and `levi secure --apply` pause and say to resume once the limit resets.

## 0.2.0 (2026-12-26)

### Added

- `levi pr` and `--pr` check first whether a pull request exists: an open one is updated, also when it comes from another branch and fixes the same, and a closed or merged one is not opened twice (`--new` does it anyway). `levi fix` skips what an open pull request fixes already.
- Pull request descriptions explain each fix in plain words: what was wrong, what it could lead to, how it is fixed, what changes in normal use, and the test that proves it.
- A fix gets a test also when the project has no test command: levi uses the test runner that comes with Node or Python, in a sandbox without network.
- A code index for agents, on your machine. `search_structure` finds code by its shape with opengrep. `callers` and `impact` come from CodeGraph and are used by default once it is installed (`levi setup codegraph`, Linux). `trace_dataflow` comes from Joern and is off by default; `levi setup joern` installs it (1.8 GB) and switches it on. CodeGraph and Joern run without network on a copy without ignored files, and the index stays outside the project.
- `levi scan` (and so `levi secure` and `levi go`) has agents read your code for vulnerabilities, also when the scanners find nothing or none is installed. Scanner findings are leads for them. On by default: it costs more agent runs than before and sends your code to the agent's provider. `--no-hunt` or `triage.hunt.enabled: false` turns it off, `triage.hunt.maxBatches` limits it, `--read-all` reads everything again.
- `levi context add <files, folders or links>`: read pentest and bug bounty reports, audits, design documents and other files, also Word files. levi takes findings and facts about the system from them, gives them to its agents, and adds what is new to the threat model without changing what is there. `levi context list` and `levi context remove`. `levi init --report` takes the same documents.
- `levi next`: the next step of check, plan, fix and pull request, with what to ask and the exact command, so that a coding agent can run the whole process. `levi secure --approve <plan id>` and `levi pr --approve <commit>` carry out exactly what was approved.
- `levi editor` also writes a skill for Codex (`.agents/skills/levi/`), and the skill now covers the whole process. If you have an earlier one, use `--force`.
- `levi secure --resume` refuses a plan that levi did not write on this machine.
- The dependency gate has an agent read npm, PyPI and Cargo packages before you adopt them (`readPackages` in `.levi/dep-policy.yaml`: `new`, `unclear` or `off`). It is on by default, can only make a verdict stricter, and sends the public package's files to the agent's provider.
- The gate sends names that look like a much more popular package to review.
- `levi tooling` and `levi tooling approve`: approve skills, MCP servers and hooks by content; later changes are reported (`agents.not-approved`).
- `levi scan` traces whether your code reaches high and critical vulnerabilities in packages, and sorts by it. Severities stay as they are. Turn it off with `triage.reachability: false`.
- `levi incident <advisory or package>`: is or was it here, since when, which CI secrets could it read, and what to do.
- `levi watch`: has a package you already use been reported as malware? `levi ci init --daily` runs it every day.
- `levi ci review`: an agent follows secrets and outside input through your pipelines and writes a report.
- `levi ci init --harden-runner`: StepSecurity's Harden-Runner in audit mode in the workflows levi writes. Off by default.
- `levi scan` reports AI model files that can run code when loaded, and code that loads them unsafely (`model.*`). Turn it off with `scanners.modelFiles: false`.
- `levi status` (what is open and what to do next), `levi undo` (delete one of levi's branches and close its draft pull request), `levi hook install` (look for secrets and check new packages before every commit) and `levi editor` (ask Claude Code or Cursor "is this safe to ship?").
- `levi scan` finds common mistakes in web apps: open Supabase and Firebase rules, secret keys sent to the browser, and Next.js routes without a login check (`app.*`). Turn it off with `scanners.appChecks: false`.
- `levi go`: check, fix and offer a draft pull request in one command, with at most three questions and results in plain words. It stops at a time limit and a budget.
- `levi secure --apply` says when the agent reports no cost, so that `--budget` cannot stop it.
- `levi ci init`: writes a GitHub Actions workflow that checks what a pull request adds, without an agent or secrets. Optional: GitHub's Security tab, and a weekly run that fixes and opens a draft pull request. Not yet tried on GitHub.
- `levi scan --since <base>`: report and fail only on findings a branch added, with settings read from the base.
- `levi scan --sarif <file>`. In GitHub Actions, findings also appear on the page of the run.
- `levi pr [branch]`: push a branch levi made and open a draft pull request. It shows the commits and asks first.
- With `--auto`, `secure`, `fix`, `deps`, `upgrade` and `dependabot` push their branch and open a draft pull request. `--no-pr` turns that off, also when `output.draftPr` is set.
- `levi deps install <packages>`: add npm and PyPI packages (npm, pnpm, uv). They and everything they pull in pass the supply-chain gate before anything is installed, and install scripts do not run.
- Optional live CVE triage, public exploits and vendor advisories for agents from [cve-mcp-server](https://github.com/mukul975/cve-mcp-server) (`knowledge.cveMcp`, off by default). Scores that rest on missing data are removed.
- `--auto`: never ask, for every command. `levi secure --auto` checks, plans and carries the plan out on its own branch. It skips no check and does not approve commands from a repository's config.
- `levi secure --apply` adds missing npm, pnpm and Yarn 4 protections itself, without an agent, and asks pnpm whether the lockfile still installs.
- `levi deps diff <base>`: gate every package that a branch added or changed in a lockfile, for CI. Exits 3 on block and 2 on hold, and takes the policy from the base branch.
- Dependency gate: updates that lose provenance, packages that are not on the public registry, and new or changed `.pth`, `setup.py`, `sitecustomize.py` and `build.rs` files go to review. `package_diff` also covers PyPI and Cargo.
- Optional GuardDog evidence (`guarddog: true`) and updates applied through Aikido Safe Chain (`safeChain: true`) in `.levi/dep-policy.yaml`. Both are off by default, and neither has been tested with the real tool yet.
- `levi scan` reports missing or weakened package-manager protections for npm, pnpm, yarn and uv (`ci.packages.*`).
- `levi scan` inventories and checks what the repository makes coding agents load: MCP servers, skills, hooks, instruction files and editor tasks (`agents.*`). Turn it off with `scanners.agentTooling: false`.
- `levi init` works out whether the system is public-facing or internal / behind a VPN, records why, and accepts `--exposure`. Entry points in the threat model say who can reach them.
- Optional Cryptogrep scanner for a cryptography inventory (`scanners.cryptogrep`, off by default).
- Optional gh-secure check of the repository's security settings on GitHub (`scanners.ghSecure`, off by default). levi only reads them. Not yet tested with the real tool.
- `levi setup --trailofbits-skills`: install Trail of Bits' skills as guidance for levi's agents.
- `levi chat`: formatted answers, time, cost and remaining context per answer, `/help`, and `exit` or `quit` without a slash.
- Anonymous usage telemetry to the configured Tariff server, if there is one: version, command, OS, architecture and Node version. Turn it off with `LEVI_TELEMETRY=0` or `DO_NOT_TRACK=1`. If Tariff is down, commands carry on.
- `levi scan --history`: look for secrets in every commit, including deleted and now-ignored files.
- Vulnerabilities on CISA's known-exploited list are rated critical and marked in reports and plans. Turn it off with `scanners.kev: false`.
- New checks in `levi scan`: no committed lockfile (`ci.packages.no-lockfile`), CI or Docker installs that can change the lockfile (`ci.unfrozen-install`), Python pins without hashes (`ci.packages.no-hashes`), risky package indexes (`ci.packages.index-confusion`), and images not pinned to a digest (`ci.image-unpinned`, `ci.gha.image-unpinned`).
- Agent sandbox: on Linux with bubblewrap, the Claude Code, Codex, Cursor and opencode programs run without access to the rest of your home directory (`agents.sandbox`, on by default when available). `levi doctor` shows its state.
- `levi deps search`: are we affected by a package? Searches all lockfiles and SBOMs offline, also in other directories. `levi deps sbom` compares two SBOMs, or one with the lockfiles.
- Dependency gate: checks npm's signatures and verifies npm and PyPI attestations with `gh`; notes stale and one-person packages (`health`); licence rules (`licenses`); publisher changes for Cargo.
- `levi scan --image <name>`: vulnerable packages and secrets in built container images, with trivy.
- Dependency folders missing from `.gitignore` (such as `node_modules` or `.venv`, at any depth) are no longer scanned unless committed. `levi init` names them and offers to add them.
- trivy no longer opens files excluded by `.gitignore`, also in submodules; before, only its findings in them were dropped.
- `levi secure --apply` carries out the plan that `levi secure` just made instead of checking again. `--plan <file>` takes another plan, `--fresh` checks again. It now stops at once, not after the checks, when there is no git repository.
- `levi secure`, also with `--apply`, works in a folder that holds several repositories: it asks which, then checks each one on its own, with its own `.levi/`, plan and branch. `--repo <dir...>` chooses without asking.
- In a folder that holds several repositories, each one's `.gitignore` now applies. Before, agents could read ignored files there, such as `.env`, and `.next` was scanned.
- `levi scan` reports publishing to npm, PyPI, crates.io or RubyGems with a stored token (`ci.publish.long-lived-token`).
- Optional checks: required reviews, access, deploy keys and the workflow token on GitHub (`scanners.github`), and versions of your packages that you did not tag (`scanners.releases`).
- `levi report` shows the time to fix; `--progress` adds dependency freshness and SBOM coverage.
- `levi init` and `levi secure` name existing tools for build isolation and for monitoring between runs.
- More lockfiles: `bun.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml` and `gradle.lockfile` are gated and searched; `mix.lock`, `pubspec.lock`, `Podfile.lock` and `Package.resolved` are searched.
- `levi deps search` takes version ranges: `'lodash@>=4 <4.17.21'`.
- npm packages built on GitLab: their attestation is verified. `levi scan --image` checks who built an image.
- `levi deps sbom-sign` and `sbom-verify`: sign an SBOM with an SSH key, and check it.
- `levi doctor --package-settings`: package-manager settings in your home directory. Printed only, never stored.
- Registry tokens stored in GitHub's settings (`scanners.github`), and the same checks for GitLab projects (`scanners.gitlab`, off by default).
- Vulnerable packages say whether the code is called (Go) or imported (npm). The severity does not change.
- `levi dependabot`: works through Dependabot's alerts and pull requests for one repository, several (`--repo`) or an organisation (`--org`). It asks first, then runs several agents at the same time, and makes one branch per repository.
- Vulnerable packages that others pull in are updated in the lockfile when the ranges allow it (npm and pnpm).
- Commits that levi makes end with its version, the agent that did the work and the one that reviewed it (`levi-version`, `levi-agent`, `levi-reviewer`). Turn it off with `output.commitDetails: false`.
- `VERSION` and this file.

### Changed

- Findings and reports are kept in `.levi/private/`, which git ignores. An existing project is asked first, and nothing moves without a yes. `levi findings private` and `levi findings shared` move them.
- Pull requests from `fix`, `deps`, `upgrade` and `secure --apply` have a short description instead of the full report, which stays in `.levi/reports/`.
- `levi fix` says that your current branch is unchanged, and asks what to do with the fix branch: keep it, show the changes, or open a draft pull request. It never merges.
- `levi chat` keeps one Claude Code session for the whole conversation.
- Exposure is no longer guessed as "internet" from a web framework alone. It stays unknown until there is evidence or an answer, and an unknown web service is still rated as public.
- Actions pinned in GitHub's `actions.lock` are not reported as unpinned.
- Existing projects will see new findings from the checks above, and some vulnerabilities move up to critical. Several rules are medium, so a CI gate on `levi scan` can start failing; `levi scan --baseline` records what is open today.
- `levi deps` no longer changes a pin in a requirements file that uses hashes, because the old hashes would no longer match. It says how to regenerate the file.
- `levi deps diff` now holds a manifest that changed without its lockfile, and requirements that are not pinned, so a pull request that passed before can fail.
- Updates with `uv` build source packages only in a sandbox, and are held without bubblewrap. Poetry updates always run in that sandbox, so without bubblewrap, or with Safe Chain on, they are all held. Updates in a project with `bun.lockb` are held, because levi cannot read that file.
- `levi upgrade` installs from the lockfile (npm, pnpm, yarn, uv; no install scripts) before it runs the tests. If that fails, it says that nothing was tested.
- Files that a test run writes or changes in one of levi's worktrees are put back, so they no longer end up in a commit.
- More dependency updates may be held for a person, because of the new review signals.
- An agent program that calls a helper elsewhere in your home directory may fail in the new sandbox. Add the path to `agents.sandbox.allowRead`, or set `agents.sandbox.mode: off`.

### Fixed

- A reviewer whose answer broke off counted as a rejection. levi asks once more now. Sending a fix back because it accepts values that start with `-` no longer uses up a retry.
- A document that no agent could read was kept as read, so that adding it again did nothing.
- `levi doctor` said opencode was available although levi withheld the key it needs. It now names the variable and the `backends.opencode.passEnv` line to add, and so does the error when a login fails. "Not authenticated" also makes levi try the next agent.
- In the sandbox, opencode and Cursor did not find their settings when `XDG_CONFIG_HOME` or another XDG variable moves them.
- `levi init` saved an empty threat model when the agent failed, and kept it from then on. It saves none now, and drafts again where an earlier version left an empty one.
- `levi go` and `levi next` told you to wait a week with every held package. They now give the reason: too new, deprecated, licence, not checked, or needs a person's look.
- When the smallest fixed npm version is deprecated (lodash 4.18.0), levi looks at the next supported one of the same major version (4.18.1).
- Reports and pull requests said "reviewed by a second agent" also when the same model wrote and reviewed a fix, or when `fix.review` was off. They now say which it was.
- The fixer and the reviewer check for values that a program would read as an option (a leading `-`), and levi sends a command-injection fix back once when its pattern accepts one.
- `levi scan` read levi's own `.levi/sbom.cdx.json` as a second set of packages, so an updated package was reported as held, and plan items as only partly done.
- Without a terminal, `levi secure` points coding agents to `levi next` instead of `--apply` and `--yes`, which skip its limits. Run `levi editor --force` to update the skill.
- With Claude Code and opencode, an agent that repeats a search, or has used three quarters of its turns, is told so, so that it finishes with an answer.
- `levi secure --apply` and `levi fix` sent findings in `package.json`, `pnpm-workspace.yaml`, `.npmrc`, CI and agent settings to a fix agent that may not change those files, so every attempt cost money and ended in `not_fixable`. They no longer reach an agent, and a failed plan item now says why.
- `--json` and `--backend` did nothing after `levi deps check`, `diff`, `search` and `sbom`.
- An agent in the sandbox kept waiting when levi's tool server had died.
- What an update changed in `bun.lock` was not gated. It is now.
- `levi doctor`, `levi deps check` and `levi deps diff` ignored your own `~/.config/levi/config.yaml` in a directory without `.levi/`, so they could use another agent than the one you chose. They follow it now.
- `levi dependabot --repo` with the same repository in different upper and lower case worked on it twice, at the same time. It now does so once.
- `levi doctor --package-settings` took `"${TOKEN}"` in `.yarnrc.yml` and empty passwords for stored logins.
- `pnpm-lock.yaml` files with two documents, which newer pnpm versions write, could not be read. All packages in them are now checked, pnpm's own included.
- When no version fits, uv's reason is shown instead of a part of its version list.
- When a package manager picked another version than the one that passed the gate, that version was not checked. It is now, and reports name it.
- `levi upgrade` could name a reviewer that had failed and been replaced by another.
- The text levi writes into `AGENTS.md` and `SECURITY_CONTEXT.md` told agents to run `levi check`, which does not exist. It now says `levi deps check`. Run `levi context` to refresh it.

## 0.1.0 (2026-12-23)

First version, developed as `seccli` and renamed to levi. To move an older project over: `git mv .seccli .levi`.

- `init`, `scan`, `fix`, `deps`, `report`, `doctor` and `mcp`: threat model, findings ledger with OWASP and ASVS mapping, fixes in a separate worktree with regression tests and blind review, and the supply-chain gate for dependency updates.
- `secure` (with `--apply`), `upgrade`, `context`, `chat`, `setup` and `logs`.
- Agent backends: Claude Code, Codex, Cursor, OpenCode, the Anthropic API and Ollama.
- CI/CD security check, end-of-life checks, import of earlier security reports, and a baseline for legacy projects.
- `.gitignore` as a boundary for agents and findings, and approval of risky settings in a repository's config.
- Optional security knowledge from a Tariff server.
- Evals against real CVEs in several languages.
