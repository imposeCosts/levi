# Pull requests: `levi pr`

Part of the [levi README](../README.md).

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

With an optional [local decision model](optional-tools.md#estimates-from-a-local-decision-model), each fix also gets a line with the model's estimate that it is complete, marked as uncalibrated. It is left out when levi merges the branch into another pull request, because nobody estimated the combination.

`levi dependabot` writes a table of the updates instead.

Every commit levi makes ends with its version, the agent that did the work and the one that reviewed it (`levi-version`, `levi-agent`, `levi-reviewer`). To leave these lines out, set this in `.levi/config.yaml`, or for all your projects in `~/.config/levi/config.yaml`:

```yaml
output:
  commitDetails: false
```

## Taking a branch back: `levi undo`

`levi undo` only takes branches that begin with `output.branchPrefix`. It prints how to get the branch back, leaves the branch on GitHub, and stops when a worktree of the branch holds changes that are not committed. `--auto` does not answer its question; `--yes` does.
