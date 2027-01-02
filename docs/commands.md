# Commands

Part of the [levi README](../README.md).

The commands you are most likely to use, by task. `levi help <command>` lists every option of one command.

## Set up a project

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
```

## Find problems

```bash
levi scan                      # scanners → agents read your code → agents verify what is new → .levi/private/reports/scan-*.md
levi scan --read-all           # agents read all of your code again, not only new and changed files
levi scan --passes 1           # agents read each file once instead of twice: about half the time and cost, may miss more
levi scan --focus src/billing  # agents read only this file or directory, or what has to do with words: --focus "password reset"
levi scan --no-hunt            # agents check what the scanners found, but do not read the code for more
levi scan --no-verify          # scanners and ledger only: no agent, no LLM calls (fast; e.g. CI)
levi triage other-scanner.sarif pentest.pdf   # check findings of other tools and testers; the real ones go into the ledger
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
```

How `init` and `scan` behave, and what each switch costs or sends: [Scanning](scanning.md).

## Fix them

```bash
levi validate                  # try open findings in a real browser on a test copy of your app (needs browser.start)
levi fix                       # patch open findings ≥ fix.minSeverity on branch levi/fix-<stamp>
levi fix semgrep:703e          # just one finding (fingerprint prefix)
levi fix --max 3 --pr          # at most 3, then push and open a draft PR
git log -p main..levi/fix-<stamp>   # review; merge it yourself
levi pr                        # push the branch and open a draft PR
levi pr levi/fix-<stamp> --base develop   # this branch, into develop
levi undo levi/fix-<stamp>     # delete the branch here and close its draft PR; asks first
levi status                    # what is open, what waits for you, and what to do next
```

More: [how a fix gets committed](fix-gates.md), [pull requests and `levi undo`](pull-requests.md).

## Dependencies and the supply chain

```bash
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
```

More: [the dependency gate](dependency-gate.md); for `levi tooling` and `levi ci review`, [earlier security testing and CI/CD](earlier-testing-and-ci.md).

## Upgrade a runtime or framework

```bash
levi upgrade nodejs            # to the newest supported Node.js line, on levi/upgrade-<…>
levi upgrade next@15           # a framework, gated like any dependency update
```

More: [legacy projects](legacy.md).

## Other commands

| command | described in |
|---|---|
| `levi go` | [README](../README.md#the-easy-way-levi-go) |
| `levi secure` | [One command: `levi secure`](secure.md) |
| `levi setup`, `levi update` | [README](../README.md#2-scanners-levi-setup) |
| `levi findings` | [README](../README.md#what-lives-in-levi) |
| `levi editor`, `levi next`, `levi hook` | [In your editor and before every commit](coding-agents.md) |
| `levi ci init` | [GitHub Actions](github-actions.md) |
| `levi logs` | [Debugging](debugging.md) |
| `levi mcp` | [Running with Claude](backends.md#running-with-claude) |

## Exit codes, for CI gates

| command | exits |
|---|---|
| `scan` | 2 when open findings at or above `--min-severity` (default `medium`) remain; false positives found by verification and baseline findings do not count (`--include-baseline` counts them) |
| `deps` | 3 if anything was blocked, 2 if anything is on hold, 0 otherwise |
| `fix` | 0 when at least one patch was committed |
| `validate` | 2 when a vulnerability was shown to work, 1 when nothing could be tried, 0 otherwise (not proof that it is safe) |
