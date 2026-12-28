# In GitHub Actions

Part of the [levi README](../README.md).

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

**The weekly run** (`--weekly`) is off by default, because it costs money: it runs `levi --auto secure --max-minutes 30` with the Anthropic API (`--max-minutes` changes the time). It needs:

- `.levi/` in the repository and the secret `ANTHROPIC_API_KEY`;
- "Allow GitHub Actions to create and approve pull requests" in the repository's settings;
- a spending limit for the key in the Claude Console: levi cannot see what the API costs.

Its token can push branches and open pull requests; levi never merges. Pull requests that a workflow opens do not start other workflows: close and reopen one to run your checks on it. Commands that only `.levi/config.yaml` sets are not run there (see [Your config and the repository's config](../README.md#your-config-and-the-repositorys-config)).

**The daily check** (`--daily`) runs [`levi watch`](dependency-gate.md#a-package-turned-out-to-be-bad-levi-incident-and-levi-watch): no scanner, no agent, no secret. It fails when a package in your lockfiles has been reported as malware since you installed it. GitHub tells whoever last edited the schedule, and stops schedules in public repositories after 60 days without activity.

**Harden-Runner** (`--harden-runner`, off by default) makes [StepSecurity's action](https://github.com/step-security/harden-runner) the first step of every job levi writes, in audit mode: it records which addresses a job contacts and sends that to StepSecurity. It is free for public repositories on GitHub's own runners; private repositories need a paid plan. After a few runs, change `egress-policy` to `block` and list the addresses you expect. levi does not add it to your other workflows.

The generated files pass zizmor. They have not run on GitHub yet.
