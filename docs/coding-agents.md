# In your editor and before every commit

Part of the [levi README](../README.md).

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

## Before every commit: `levi hook`

```bash
levi hook install   # check for secrets and new packages before every commit, on this computer
levi hook remove
```

**The commit hook** looks for secrets in the staged files (gitleaks). When a manifest or lockfile is staged, it also runs the dependency gate on your working tree, which asks the package registries. A secret, a held or blocked package, or a check that could not run stops the commit; `git commit --no-verify` skips the hook once. It does not replace a hook that is there, or write to one that another tool such as husky keeps: add the line `levi hook run` there yourself.
