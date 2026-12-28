# How a fix gets committed

Part of the [levi README](../README.md).

Each finding is handed to the fix agent inside a git worktree. The agent is told to find the root cause, look for variants and make the smallest change. A patch is committed only if it passes every gate:

1. **Scope.** Only the finding's file, other code in its package, and tests. Never manifests, lockfiles, CI, Dockerfiles or IaC (other than the finding's own file), build scripts, scanner or coding-agent configuration (`CLAUDE.md`, `.cursor/`, `.mcp.json`, …), `.git` or `.levi`.
2. **Rescan.** The finding is gone and nothing new appears at medium or above, compared with a rescan taken before the edit. The finding counts as still there if its fingerprint (the flagged code) appears anywhere in the file, so moving vulnerable code does not pass. If the scanner cannot run, the patch is rejected, not assumed good.
3. **Regression test** (a separate test-writer agent; see below). It must fail without the patch and pass with it.
4. **Test suite.** The configured test command passes. This applies only when the suite passed before the change. In a monorepo (pnpm/npm/yarn workspaces, `go.work`, Cargo workspaces) the gate runs the tests of the finding's own package, with that package's own before-the-change result (`fix.workspaceTests`).
5. **Blind review.** A second agent sees only the diff (patch and test) and the file:line/category. It never sees the finding text, so it cannot be steered by it. It must accept. levi uses another backend than the fixer's when one is available. When the same model wrote and reviewed a patch, the terminal, the report and the pull request say so: that is a separate run, but not an independent second opinion.

If a gate rejects a patch, the change is discarded and the reason goes back to the agent (`fix.retries`). Commits are made as `levi <levi@localhost>` and carry a `levi-finding:` trailer, plus a line saying which regression test proves the fix (or why there is none). levi never merges; you review the branch or the draft PR.

## Regression tests: proof that the patch fixes the bug

The fix agent doesn't write its own test, so it cannot write one that just agrees with its patch. Once the patch has passed the rescan, a **test-writer agent** (role `test`) gets the finding, the diff and the fix agent's note on how to trigger the bug. It writes one test in the project's own framework and layout. The test drives the pre-existing entry point with a malicious input (plus a benign one), stubs sinks such as the shell or the database, and asserts the security property.

Then levi checks the test itself, with no LLM involved:

| check | how | if it fails |
|---|---|---|
| only test files were written | path rules per ecosystem (`*.test.ts`, `test_*.py`, `*_test.go`, `FooTest.java`, `tests/`, …); the patched files must be byte-identical | the extra files are discarded and the reason goes back to the agent |
| passes **with** the patch | `fix.regressionTests.fileCommand` with `{files}` (e.g. `node --test {files}`, `npx --no vitest run {files}`, `pytest -q {files}`), or the whole `fix.testCommand` if that passed on HEAD | retry with the test output |
| fails **without** the patch | the patched files are swapped back to their `HEAD` contents, the test runs, then the patch is put back | "your test also passes on the vulnerable code": retry |
| fails for the right reason | a failure caused by loading or compiling (`Cannot find module`, `is not a function`, `ImportError`, `undefined:`, …) doesn't count: the test probably calls something only the patch added | retry |

Only a test that passes every check is kept and committed with the fix. Otherwise the test files are removed. Then, depending on config, the fix is committed without a test (`required: false`, the default; the report and commit message say so) or rejected (`required: true`):

```yaml
fix:
  regressionTests:
    enabled: true        # false = the fix agent writes its own (unverified) test, as before
    required: false      # true = no verified regression test, no commit
    retries: 1
    fileCommand: ["node", "--test", "{files}"]   # detected by `init` for node --test, vitest, jest, mocha, pytest
```

**A project without a test command** still gets a test when the finding is in JavaScript, TypeScript or Python. levi then uses the runner that comes with the language: `node --test` or `python3 -m unittest`. It adds no packages and does not change `package.json`. Nobody has approved running this project's code, so these tests run only in the bubblewrap sandbox, without network and home directory, and cannot write to the project. Without bubblewrap the step is skipped, and the pull request says why. For other languages, set `fix.testCommand`.

Secret findings (gitleaks) skip this step, because there is no behaviour to test; rotate the secret instead.
