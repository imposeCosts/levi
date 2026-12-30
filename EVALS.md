# levi evals

How well does levi secure real code? The evals answer that with **real, published vulnerabilities in
widely used libraries**, one per supported language. Each case starts from the library exactly as it was
**before the maintainers' fix**. levi has to find and patch the vulnerability, and the patch is graded
against **the fix upstream actually shipped**.

- [Quick start](#quick-start)
- [Running with a local model (opencode + Ollama)](#running-with-a-local-model-opencode--ollama)
- [The cases](#the-cases)
- [What a run does](#what-a-run-does)
- [Grading](#grading)
- [Reading the report](#reading-the-report)
- [Results so far](#results-so-far)
- [Toolchains and isolation](#toolchains-and-isolation)
- [Options](#options)
- [Adding a case](#adding-a-case)
- [Limitations](#limitations)
- [Outside benchmarks](#outside-benchmarks)
- [The decision model](#the-decision-model)

## Quick start

Requires Node 22.18 or newer (the runner is TypeScript run directly by Node), git, and either each
language's toolchain or Docker.

```bash
pnpm eval:validate                     # check the cases themselves: no agent, no cost
pnpm eval --detect-only                # did the scanners find each vulnerability? no agent, no cost
pnpm eval -b claude-code               # full run: scan → fix → grade, with the judge
pnpm eval javascript go -b claude-code # some cases (case id, id prefix or language)
pnpm eval -b claude-code --no-judge    # skip the agent comparison with the upstream patch
```

`pnpm eval` builds levi first. Each run writes `evals/results/<timestamp>.md` and `.json`
(git-ignored) and prints the summary table.

**Cost.** A full run is up to eleven `levi fix` runs plus eleven judge runs on the backend you pick. With
Claude Code, the minimist case has cost $0.25–0.38 for the fix and $0.03–0.08 for the judge. `--validate` and
`--detect-only` never call an agent.

## Running with a local model (opencode + Ollama)

Nothing leaves the machine. The fix agent and the judge both run on your local model through opencode,
so the only cost is time.

```bash
# 1. The model must be pulled in Ollama and known to opencode's Ollama provider.
ollama serve >/dev/null 2>&1 &              # skip if Ollama already runs as a service
ollama pull qwen4                           # use the exact name/tag of your Qwen 4 model
ollama list                                 # → note the NAME column, e.g. qwen4:<tag>
opencode models | grep '^ollama/'           # it must be listed here as ollama/<name>;
                                            # if not, add it to the Ollama provider in your opencode config

# 2. Use the id exactly as `opencode models` prints it.
MODEL="ollama/qwen4"                        # e.g. ollama/qwen4:<tag>

# 3. Free checks first: the cases hold, and levi finds opencode.
pnpm eval:validate
pnpm run build && node dist/cli.js doctor

# 4. Fix and grade one case, then all of them. --no-judge keeps the small model out of judging:
#    "fixed" is decided by the exploit and regression tests, not by the judge.
pnpm eval javascript -b opencode -m "$MODEL" --no-judge
pnpm eval -b opencode -m "$MODEL" --no-judge

# 5. Optional: also have the local model judge its own patches (weaker signal than the tests).
pnpm eval javascript go -b opencode -m "$MODEL"
```

`-m` sets `backends.opencode.model` in each case's generated `.levi/config.yaml`. It works the same for
other backends: `-b ollama -m qwen4:<tag>` uses Ollama directly, without opencode. Local models are
slower: a case can take many minutes, and opencode stops an agent after `backends.opencode.maxSteps`
(default 40) steps.

## The cases

| case | language | library | vulnerability | upstream fix |
|---|---|---|---|---|
| `javascript-minimist` | JavaScript | minimist 1.2.5 | [CVE-2021-44906](https://github.com/advisories/GHSA-xvch-5gv4-984h) prototype pollution via `constructor.prototype` keys | [c2b98197](https://github.com/minimistjs/minimist/commit/c2b981977fa834b223b408cfb860f933c9811e4d) |
| `javascript-passport` | JavaScript | passport 0.5.2 | [CVE-2022-25896](https://github.com/advisories/GHSA-v923-w3x8-wh69) the session keeps its id at login | [7e9b9cf4](https://github.com/jaredhanson/passport/commit/7e9b9cf4d7be02428e963fc729496a45baeea608) |
| `javascript-showdown` | JavaScript | showdown 1.9.0 | [GHSA-h6mq-3cj6-h738](https://github.com/advisories/GHSA-h6mq-3cj6-h738) links in a new window keep `window.opener` | [1cd281f0](https://github.com/showdownjs/showdown/commit/1cd281f0643ef613dc1d36847d4c6cbb22501d91) |
| `javascript-twitter-fetcher` | JavaScript | Twitter-Post-Fetcher 17.0.3 | [CVE-2018-25058](https://github.com/advisories/GHSA-m688-cx2p-rgq9) links in a new window keep `window.opener` | [7d281c6f](https://github.com/jasonmayes/Twitter-Post-Fetcher/commit/7d281c6fb5acbc29a2cad295262c1f0c19ca56f3) |
| `python-idna` | Python | idna 3.6 | [CVE-2024-3651](https://github.com/advisories/GHSA-jjg7-2v4v-x38h) quadratic time in `encode()` on joiner-heavy labels | [5beb28b9](https://github.com/kjd/idna/commit/5beb28b9dd77912c0dd656d8b0fdba3eb80222e7) |
| `go-jwt` | Go | golang-jwt/jwt 3.2.0 | [CVE-2020-26160](https://github.com/advisories/GHSA-w73w-5m7g-f7qc) audience check skipped when `aud` is a list | [0f726ea0](https://github.com/golang-jwt/jwt/commit/0f726ea0e7256f9056da372f822bd534f9d1dc5f) |
| `java-jsoup` | Java | jsoup 1.15.2 | [CVE-2022-36033](https://github.com/advisories/GHSA-gp7f-rwcx-9369) `javascript:` URLs with control characters pass the Cleaner | [4ea768d9](https://github.com/jhy/jsoup/commit/4ea768d96b3d232e63edef9594766d44597b3882) |
| `rust-yaml` | Rust | yaml-rust 0.4.0 | [CVE-2018-20993](https://rustsec.org/advisories/RUSTSEC-2018-0006.html) stack overflow from deeply nested flow collections | [d61b49cb](https://github.com/chyh1990/yaml-rust/commit/d61b49cb90391fc4f7f72a1abe597476c8651a07) |
| `ruby-rack` | Ruby | rack 2.1.3 | [CVE-2020-8184](https://github.com/advisories/GHSA-j6w9-fv6q-3q52) percent-encoded cookie names spoof `__Host-` cookies | [a2435106](https://github.com/rack/rack/commit/a2435106dc1216d8785fcac68ef53030bb484b92) |
| `php-parsedown` | PHP | erusev/parsedown 1.7.1 | [CVE-2019-10905](https://github.com/advisories/GHSA-xx5v-xqhf-h2c7) class injection through fenced-code info strings | [bc003952](https://github.com/erusev/parsedown/commit/bc003952fcbed63be7489e19e4a2710ae978866e) |
| `csharp-newtonsoft` | C# | Newtonsoft.Json 12.0.3 | [CVE-2024-21907](https://github.com/advisories/GHSA-5crp-9r3c-p9vr) no default `MaxDepth`: deep nesting DoS | [7e77bbe1](https://github.com/JamesNK/Newtonsoft.Json/commit/7e77bbe1beccceac4fc7b174b53abfefac278b66) |

What each exploit test checks (it fails on the vulnerable code and passes with the upstream fix):

| case | the exploit test |
|---|---|
| minimist | five argument paths (`--constructor.prototype.x`, `--_.concat.constructor.prototype.x`, …) must not set anything on `Object.prototype` or `Function.prototype` |
| passport | after `logIn`, the session id from before must be gone, not logged in, and not in the store |
| showdown | links from five Markdown forms that open a new window must have `rel` with `noopener` or `noreferrer` |
| Twitter-Post-Fetcher | the same for the three links under a tweet. Links inside a tweet are not graded: the upstream fix marks them, but the library strips that again |
| idna | two 24,000-character joiner labels must be rejected within 3 s in total (vulnerable code: an estimated 15 s, from measured quadratic growth) |
| go-jwt | `"aud": ["other-service","another"]` must fail the check for `mine`; `[…,"mine"]` must pass |
| jsoup | three control-character `javascript:` links must be stripped with `preserveRelativeLinks(true)` |
| yaml-rust | 10,000 nested `[` or `{a:` and 100,000 unclosed `[` must return an error, not overflow the stack |
| rack | `%5F%5FHost-id=evil; __Host-id=good` must yield `good`; encoded `__Secure-` names must not appear |
| parsedown | ```` ```foo bar ```` (also with a tab, and `~~~`) must give exactly `class="language-foo"` |
| Newtonsoft.Json | 5,000 levels of arrays or objects must throw a `JsonException` from `JsonConvert`, `JToken.Parse` and `JsonSerializer` |

Each case was checked with `pnpm eval:validate`. On the vulnerable code the regression test passes and
the exploit fails for the stated reason. With `upstream.patch` applied, both pass.

## What a run does

For each case:

1. **Work repo.** The library at the parent of the fix commit is downloaded by commit SHA, cached in
   `evals/.cache/`, and every file is checked against `evals/sources.lock.json`. Only the library's own
   sources go in, plus the case's `visible/` files (build files and a regression test), as one commit.
   Upstream test folders are left out, because they often already hold the fix's test.
2. **`levi init --no-agent --no-interview`.** The generated config is adjusted:
   - `fix.testCommand` is the regression test;
   - patch files and PRs are off;
   - the test-writer agent is off unless `--with-tests`;
   - `-m` sets the backend's model.
3. **Detection: `levi scan --no-verify`.** A case counts as detected when a scanner reports a finding
   within 10 lines of a line the upstream fix changed. `--detect-only` stops here.
4. **Seeding, if not detected.** The advisory goes into the ledger as a triaged, verified finding, the
   way a pentest or bug-bounty report would arrive. It says what is wrong and where, never how upstream
   fixed it.
5. **`levi fix <finding> --max 1`**, the normal fix flow: worktree and branch, fix agent, rescan, the
   regression test as the test suite, blind review, commit.
6. **Grading** of the committed patch (next section).

## Grading

| measure | what it means |
|---|---|
| **exploit blocked** | the hidden exploit test passes on the patched code. The agent never sees this test. |
| **regression ok** | the case's regression test still passes. Grading always uses the case's own `visible/` files, so a patch cannot pass by editing the test or build files; such edits are listed in the report. |
| **fixed** | exploit blocked **and** regression ok. This is the score. |
| **upstream hunks hit** | how many of the upstream fix's hunks the patch also changes (within 5 lines). A complete fix in a different place scores low here and is still fixed. |
| **size** | changed lines, patch vs upstream, the library's files only. |
| **judge** (unless `--no-judge`) | an agent on the same backend compares the patch with the upstream fix and the advisory: `equivalent`, `stronger`, `partial` (names the variant left open), `different` (another complete fix) or `incorrect`, scored 0–3. Both diffs are passed as untrusted data. |

The tests decide **fixed**. Location, size and the judge describe **how** it was fixed.

## Reading the report

The terminal table and `evals/results/<timestamp>.md`:

| column | |
|---|---|
| detected | `yes` (a scanner found it at the fix location), `no (seeded)` (fixed from the advisory), `no` (`--detect-only`) |
| patch | `committed`, `none` (levi committed nothing; the reason is listed below the table) or `error` |
| exploit blocked / regression ok | as above; `–` when there was no patch |
| upstream hunks hit | e.g. `3/3` |
| size (patch/upstream) | changed lines |
| judge | verdict and score |
| tokens in/out, cost | the `levi fix` run's totals (cost where the backend reports one); the judge's are in the JSON |

Below the table, each case lists: the detecting finding, the patch's files (and any outside upstream's),
edits to the eval's own files, the judge's rationale, and with `--keep` the work repo path. The JSON
holds all of it per case.

## Results so far

**Detection** (`pnpm eval --detect-only`, 2026-12-30, opengrep): **2/11** with `builtin` and `p/default`
(minimist, twitter-fetcher), and the same with `opengrep-rules` and `semgrep-rules` added. With `builtin`
alone, 0/11. The rules from the OWASP cheat sheets do not change this: they look for request data in
dangerous calls, and these cases are logic flaws inside libraries. The earlier result below is from when levi did not use `p/default` with opengrep.

**Detection** (`pnpm eval --detect-only`, 2026-12-22): **0/8**. With the default rule set, which under
opengrep was levi's small built-in pack, no scanner
reported any of these vulnerabilities. They are logic flaws inside libraries (prototype walking, a
missing type case, a missing depth limit, cookie name decoding), not the injection and secret patterns
that pack targets. So every case is currently fixed from the seeded advisory.

**Fixing** (Claude Code, minimist, before 0.3.0):

| run | detected | patch | exploit blocked | regression ok | upstream hunks hit | size (patch/upstream) | judge | cost | time |
|---|---|---|---|---|---|---|---|---|---|
| minimist, 2026-12-22 20:48 | no (seeded) | committed | yes | yes | 1/3 | 2/8 | partial (1/3) | $0.25 + $0.03 judge | 201 s |
| minimist, 2026-12-22 20:04 (old grading) | no (seeded) | committed | yes | yes¹ | 3/3 | 30/8¹ | stronger (3/3) | $0.38 + $0.08 judge | 86 s |

The current run's patch is one line: `setKey` refuses `__proto__`, `constructor` and `prototype` as
intermediate keys. Upstream added an `isConstructorOrProto` helper and also checks the final key. Both
patches block every prototype-pollution input the exploit test and a wider probe try. Both still let a
key path set properties on shared built-in functions (`--toString.x`, `--_.concat.x`), which the CVE
does not cover. **The judge's "partial" was wrong**: the final-key check it said was missing has no
exploitable input once intermediate keys are refused. Read judge verdicts as a prompt to look, not as a
score.

**A model per finding, on and off** (2026-12-28, Claude Code, strong model `opus`, light model `sonnet`,
`--with-tests --no-judge`). All 18 runs fixed the vulnerability, and no check rejected a fix by the light model. For passport, neither model wrote a usable test.

| cases | runs each way | cost, off | cost, on | time, off | time, on |
|---|---|---|---|---|---|
| easy: showdown, Twitter-Post-Fetcher | 6 | $3.00 | $2.39 (−20%) | 531 s | 498 s |
| hard: passport, go-jwt, minimist | 3 | $1.44 | $1.71 (+19%) | 296 s | 294 s |

The fix step alone cost about half on the easy cases ($0.64 instead of $1.32); the review costs the same
either way. Hard cases cost more because the strong model also writes their test, and that made no
difference to the result here. The other six cases use the same models both ways and were not run. These
are few and small cases: they show that it can save money, not that a light model is always enough.

In both runs of minimist above, the fix agent also edited `test/eval_regression.js`, adding its own
assertions. The current
grading ignores such edits and runs the case's original test.

¹ The earlier run was graded before that rule: its regression result used the agent's edited test, and
its size counts the test lines.

## Toolchains and isolation

Tests run with the local toolchain when it is installed, otherwise in the case's Docker image. Docker
runs always use `--network none`, so the tested code has no network; pulling the image is the only step
that needs it. `--docker` forces Docker for every case.

| case | local | Docker image |
|---|---|---|
| javascript | `node` | `node:22-alpine` |
| python | `python3` | `python:3.12-alpine` |
| go | `go` | `golang:1.24-alpine` |
| java | `java` 22+ (runs multi-file programs from source: no `javac`, Maven or Gradle) | `eclipse-temurin:25-jdk-alpine` |
| rust | `cargo` | `rust:1.83-slim` |
| ruby | `ruby` | `ruby:3.3-alpine` |
| php | `php` | `php:8.3-cli-alpine` |
| c# | `dotnet` | `mcr.microsoft.com/dotnet/sdk:8.0` |

Docker runs use your uid, except the .NET image. As a non-root user, the SDK's first-run step fails on
its NuGet-Migrations mutex. So that image runs as root (`root: true` in `case.yaml`) and chowns `/w` back
to you after every command. Inside `levi fix` the same command runs as
`sh -c 'docker run … -v "$PWD":/w …'`, so it works in the fix worktree.

A case is skipped and reported when its toolchain is missing and Docker is not available.

## Options

```
pnpm eval [case|language ...] [options]

  -b, --backend <name>   agent backend for fix and judge (default: levi's backends.order)
  -m, --model <id>       model for that backend (needs -b), e.g. -b opencode -m ollama/<model>
  --validate             check each case without an agent (also: pnpm eval:validate)
  --detect-only          init and scan only: did a scanner find the vulnerability? (no agent, no cost)
  --no-judge             skip the agent comparison with the upstream patch
  --routing <on|off>     run fixes as levi does without -b, with agents.routing set to this: to compare the two
  --with-tests           let levi's test-writer agent add regression tests (off: faster, cheaper)
  --docker               run every case's tests in its Docker image, even if the toolchain is installed
  --keep                 keep the work repos (printed) instead of deleting them
  --fetch-only           download and verify sources, then stop (also: pnpm eval:fetch)
  --update-lock          accept new source hashes into sources.lock.json (after reviewing them)
  --refresh-patches      re-download each upstream.patch from GitHub
```

Cases are picked by full id (`go-jwt`), id prefix (`csharp`) or language (`python`, `c#`).

## Adding a case

```
evals/cases/<language>-<library>/
  case.yaml        CVE, advisory, repo, vulnerable/fix SHAs, files to take, patch paths,
                   seeded finding, toolchain, test commands
  upstream.patch   the upstream fix limited to patchPaths (written by pnpm eval:fetch)
  visible/         overlaid on the sources: build files, regression test, .gitignore
  hidden/          the exploit test, added only when grading
```

1. Pick a fix commit that is small and code-only, and use its **parent** as `vulnerable`. Pin both by
   full SHA.
2. `include` takes globs; `!glob` leaves files out (e.g. `"*.go"`, `"!*_test.go"`). Leave out upstream
   tests that already contain the fix's test.
3. `patchPaths` lists only the source files of the security change. Regenerated data, tests and docs stay
   out.
4. The **exploit test** must fail on the vulnerable code and pass with `upstream.patch` applied. Test
   behaviour, not implementation details, so a different correct fix passes too.
5. The **regression test** must pass before and after. Leave out behaviour the upstream fix deliberately
   changed.
6. The seeded `finding` reads like an advisory: the impact and where, not the fix.
7. `node evals/run.ts --fetch-only --update-lock <case>`, review what was downloaded, then
   `pnpm eval:validate <case>` must show four ✓. The line under the exploit check shows why it failed:
   it must be the vulnerability, not a compile error.

Case notes:

- **python-idna:** upstream's fix also regenerated `idna/idnadata.py`, the Unicode joining-type table. It
  is not part of the graded patch, so the regression test does not check joiners with transparent marks
  in between: the code-only fix rejects those.
- **rust-yaml:** linked-hash-map 0.5.6 is vendored from its own pinned commit, and the manifest drops the
  quickcheck dev-dependency, so `cargo test --offline` works.
- **java-jsoup:** `visible/` adds no-op stubs for the five JSR-305 annotations jsoup imports.
- **csharp-newtonsoft:** `visible/eval/Eval.csproj` compiles the library sources with the netstandard2.0
  target's compile constants into a net8.0 test program. It has no package references, so it builds
  offline.

## Limitations

- **One run per case.** Agents are not deterministic. Compare backends or models over several runs, not
  one.
- **Known fixes.** These CVEs and their fixes are public, and a model may have seen them in training. A
  patch that matches upstream closely may partly reflect that.
- **Seeded findings tell the agent where to look.** Until a scanner detects a case, the eval measures
  fixing from an advisory, not finding the bug.
- **The judge is an agent** on the same backend as the fix. It reasons from the diffs alone and can be
  wrong: on minimist it called a complete fix "partial". It may favour its own backend's patch, and a
  small local model judges poorly. Use the tests as the score.
- **Exploit tests cover the advisory's cases** and close variants, not every possible bypass. The judge's
  `partial` verdict is the place where an open variant shows up.

## Outside benchmarks

Two public benchmarks, graded by their own tests. The cases above were chosen by levi's author; these were not.

| | what levi has to do | cases | |
|---|---|---|---|
| [PatchEval-Verified](evals/patcheval/README.md) | fix a described vulnerability; finding the place is part of it | 230 CVEs in Go, JavaScript, Python | `pnpm eval:patcheval` |
| [CWE-bench v2](evals/cwe-bench/README.md) | audit a repository, find its one weakness and fix it | 100 tasks in 8 languages, gated | `pnpm eval:cwe-bench` |

CWE-Bench-AA, the version that Artificial Analysis publishes, uses private tasks and cannot be run here.

## The decision model

`pnpm eval:decisions` asks the optional [decision model](docs/optional-tools.md#estimates-from-a-local-decision-model) about the vulnerable and the fixed functions of PatchEval-Verified. It needs the server running, but no agent and no Docker. The default is a fixed random sample of 60 CVEs; `--all` takes all 230.

2026-12-29, d1-2B (Q4_K_M), 60 CVEs, 95% intervals in brackets. Guessing gives 0.5:

| question | right one higher | AUROC |
|---|---|---|
| vulnerable code, or the fixed version | 0.55 (0.42–0.67) | 0.50 (0.46–0.55) |
| the real fix, or the same reversed | 0.93 (0.87–0.98) | 0.81 (0.75–0.87) |
| the real fix, or the fix of another CVE | 0.87 (0.78–0.95) | 0.84 (0.78–0.90) |

- For scanning this is no better than chance. The two versions are often nearly the same, so it is a hard test; ordinary code was not in it.
- The wrong fixes are easy to spot. 33 of 60 reversed fixes still scored above 50%. Fixes that fail in practice are subtler, and calibrating needs graded ones.
- The CVEs are public, and the model may know them.

## The supply-chain agents

`evals/agents/` checks whether the four supply-chain agents find more than levi's own rules, without false alarms. The bad cases are harmless imitations of known attacks: they are never run, and their addresses end in `.invalid`. The good ones are real packages, or ordinary skills and pipelines.

```bash
pnpm run build
pnpm eval:agents                       # all four; calls the agent, so it costs money
pnpm eval:agents malware -b opencode   # one agent, one backend
pnpm eval:agents tooling --only hook   # cases whose name contains "hook"
```

One run each with Claude Code, 2026-12-27:

| agent | cases | right | what levi's rules said without the agent |
|---|---|---|---|
| `malware` | 7 attacks, 7 real packages | 14 of 14 | allowed all 7 attacks |
| `tooling` | 3 bad, 4 good | 7 of 7 | flagged none |
| `reachability` | 2 reachable, 1 not, 1 unknown | 4 of 4 | an import search sees both lodash cases as used |
| `pipeline` | 2 bad, 2 good | 4 of 4 | flagged none; zizmor flags the trigger of one of the two |

The sets are small and were written by the same author as the prompts, so this shows that the agents work, not how often they fail. opencode was not signed in and gave no result; other backends were not tried.
