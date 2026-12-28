# Working on levi

This is about changing levi itself. To use it, start with the [README](README.md).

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

The evals, and how to add a case: [EVALS.md](EVALS.md).
