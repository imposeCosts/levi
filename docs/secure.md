# One command: `levi secure`

Part of the [levi README](../README.md).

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

## Carrying out the plan: `levi secure --apply`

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
| end-of-life runtimes and frameworks | [`levi upgrade`](legacy.md) |
| design changes, manual verification, held packages, other findings in files no agent may change (manifests, lockfiles, CI, package manager and agent settings) | listed under "by hand" in the report |

`--budget <usd>` and `--max-minutes <n>` are checked before every item and every finding: when one is reached, levi finishes the step it is on, records where it stopped in `.levi/.work/runs/<id>.json`, and `--resume` continues on the same branch. At the end it rescans the branch and writes `.levi/private/reports/secure-<stamp>.md`: open findings by severity before and after, each item's outcome and commits, the cost, and the patches. Then it refreshes the security context and the SBOM.

## Without questions: `--auto`

`--auto` works with every command, before or after its name: levi never asks and carries on with the default answers.

| command | with `--auto` |
|---|---|
| `levi secure` | same as `--apply --yes`: checks, writes the plan and carries it out on its own branch. In a folder of repositories: in all of them |
| `levi init` | the agent sets the project up (`--mode auto`) |
| `levi setup`, `levi dependabot` | start without asking (`--yes`) |
| `levi pr` | pushes the branch and opens the draft PR without asking (`--yes`) |
| `levi fix`, `levi context` and others | leave out their questions |

It costs agent tokens without a limit, so add `--budget <usd>` and `--max-minutes <n>` to `secure` and `dependabot`. A budget only works with agents that report a cost, which the Anthropic API, Codex, Antigravity and Ollama do not, and Grok only sometimes. `--auto` skips no check: the supply-chain gate, the reviews and the agent sandbox stay. It does not approve commands, hosts or paths from a repository's config (add `--trust-repo-config`); those are left out with a warning. `levi chat` still takes your questions.

With `--auto`, `secure`, `fix`, `deps`, `upgrade` and `dependabot` also **push their branch to `origin` and open a draft pull request** (`dependabot`: only branches whose tests pass). Add `--no-pr` to push nothing. Without `gh` or a remote, levi warns and the branch stays on your computer.

## A folder of repositories

```bash
cd ~/projects && levi secure           # asks which repositories, then checks each and writes a plan for each
levi secure --apply                    # carries the plans out: a branch in every repository that needs one
levi secure --repo web api             # only these; --yes takes all without asking
```

In a folder that is no git repository but holds some, `levi secure` runs once per repository, one after the other. Each gets its own `.levi/`, threat model, plan and branch, and its own agent cost. A first run takes the profile from the code without an interview: run `levi init --mode interview` in a repository to confirm it. A repository that fails does not stop the others. `--budget` and `--max-minutes` cover the whole run, and `--resume` continues every repository that stopped. Files outside the repositories are not checked. A `.levi/` in the folder itself is only used by the other commands, such as `levi scan`.
