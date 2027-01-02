# How a fix gets committed

Part of the [levi README](../README.md).

Each finding is handed to the fix agent inside a git worktree. The agent is told to find the root cause, look for variants and make the smallest change. A patch is committed only if it passes every gate:

1. **Scope.** Only the finding's file, other code in its package, and tests. Never manifests, lockfiles, CI, Dockerfiles or IaC (other than the finding's own file), build scripts, scanner or coding-agent configuration (`CLAUDE.md`, `.cursor/`, `.mcp.json`, …), `.git` or `.levi`.
2. **Rescan.** The finding is gone and nothing new appears at medium or above, compared with a rescan taken before the edit. The finding counts as still there if its fingerprint (the flagged code) appears anywhere in the file, so moving vulnerable code does not pass. If the scanner cannot run, the patch is rejected, not assumed good.
3. **Regression test** (a separate test-writer agent; see below). It must fail without the patch and pass with it.
4. **Test suite.** The configured test command passes. This applies only when the suite passed before the change. In a monorepo (pnpm/npm/yarn workspaces, `go.work`, Cargo workspaces) the gate runs the tests of the finding's own package, with that package's own before-the-change result (`fix.workspaceTests`).
5. **Browser**, when `browser.start` is set and the vulnerability shows in a page. An exploit that worked before the patch must fail with it, and normal use of the page must still work ([below](#in-a-real-browser)).
6. **Attack on the patch**, for high and critical findings. Another agent looks for a way around it ([below](#an-attack-on-the-patch)). Only a way that levi has seen working rejects the patch.
7. **Blind review.** A second agent sees only the diff (patch and test) and the file:line/category. It never sees the finding text, so it cannot be steered by it. It must accept. levi uses another backend than the fixer's when one is available. When the same model wrote and reviewed a patch, the terminal, the report and the pull request say so: that is a separate run, but not an independent second opinion.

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

## An attack on the patch

A patch can stop the input from the finding and let the next one through. So another agent (role `attack`, a strong model, on another backend than the fixer's when there is one) gets the finding and the patch, and looks for a way around it. What it says decides nothing. levi runs what it wrote:

- **In the browser**, when the exploit was shown there before the patch: a new exploit, judged like the first one.
- **With two tests**, when a regression test proved the patch: an attack, and harmless use of the same entry point. levi runs both on the patched code and on the old code. The attack must get through both times, and harmless use must work both times. The attack test has to say in agreed words that the harm happened, so a patch that refuses the input with an error is not taken for a broken one.

An attack that works sends the patch back to the fix agent, and the next patch has to stop it too. The two tests are not committed; the test writer is asked to cover the input in the regression test.

When the agent suspects a way and cannot show it, the patch goes on. The report in `.levi/` says what it suspects. The commit and the pull request only say that there is a suspicion, because they can be public: **read the report before you merge.**

If nothing can be run (no browser and no proven test), there is no attack.

```yaml
fix:
  attack: high    # high = high and critical findings; all; off
```

It costs about one more run of a strong model per fix.

## In a real browser

For vulnerabilities that show in a web page (cross-site scripting, open redirects, missing access checks, injection whose result a visitor sees), levi can try the attack on your running app. It is off until you say how to start the app:

```yaml
browser:
  start: ["npm", "run", "dev"]    # runs in a sandbox; levi asks you to approve it once
  url: http://127.0.0.1:3000      # this machine only, on a port nothing else uses
  dir: .                          # directory of the app in the repository
  env: { DATABASE_URL: "file:./test.db" }   # committed, so no secrets
  readySeconds: 90
  maxFindings: 5                  # per scan, and per `levi validate` without ids
```

**Use test data only.** The exploits are sent to this app and to whatever it is connected to. The agent is told to do nothing harmful, but nothing enforces that inside your app. Files that git ignores, such as `.env`, are not in the checkout levi starts, so name a test database in `env`.

It needs Linux with bubblewrap, and Chrome or Chromium; `levi setup` does not install a browser, because the usual downloads come without a checksum.

How it works:

1. levi starts the app from its own checkout, without your home directory and tokens, and a browser with an empty profile. The browser can reach the app and no other address.
2. The `browser` agent reads the code and writes two scripts: the exploit with its evidence, and normal use of the same page. It never holds the browser; levi carries the steps out and tells it what happened. It has four rounds.
3. levi decides whether it worked. The exploit must show its evidence, normal use must work and must not show it. Each run has a new random word in it, so nothing left from before counts. Cross-site scripting counts only when a script really ran, an open redirect only when the browser was sent to the attacker's host.
4. After a patch, the same scripts run again. If the exploit still works, the page is broken or the app no longer starts, the patch is rejected and the agent is told why.

If the exploit cannot be shown on the old code, the patch passes through the other gates as before, and the report says that no browser checked it. **"Not shown" does not mean safe**, and never closes a finding or lowers its severity. The browser repeats the exploit that worked; [the next step](#an-attack-on-the-patch) looks for ways around the patch.

```bash
levi validate                   # try the most severe open findings; exits 2 when one works, 1 when nothing could be tried
levi validate opengrep:703e     # only this one
```

`levi scan` does the same for new findings of high and critical severity, unless you pass `--no-verify`. Both use your last commit, without uncommitted changes.
