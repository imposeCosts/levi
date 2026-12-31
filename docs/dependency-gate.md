# The dependency gate

Part of the [levi README](../README.md).

Each candidate version is checked against every source in parallel:

- **OSV**: vulnerabilities, plus `MAL-` malicious-package advisories.
- **GitHub advisories**: `type=malware`.
- **Socket.dev**: alerts and scores (when `SOCKET_API_KEY` is set).
- **deps.dev**: publish date, SLSA provenance (of the current version too, to see whether it disappeared or names another repository), OpenSSF Scorecard, licence.
- **The registry**: publish time, new install scripts, publisher and maintainer changes, deprecation. When the smallest fixed npm version is deprecated, levi looks at the next supported one of the same major version instead. The agent can read a `package_diff` for npm, PyPI and Cargo.
- **Package contents** (PyPI and Cargo, only for updates that would otherwise pass or go to review): levi downloads both versions, checks their sha256 and reads them in memory. New or changed `.pth` files, `setup.py`, `sitecustomize.py` and `build.rs` go to review. Nothing in them is run.
- **Signatures** (npm and PyPI, at the same point): npm's signature on the version is checked, and a Sigstore attestation is verified with `gh attestation verify` against the downloaded file. levi then compares the repository that built it with the one the package names. It also compares it with the repository that built the version in use, which matters when deps.dev does not know the new version yet. npm packages built on gitlab.com are verified by npm itself (`npm audit signatures`), without installing them. Others are listed as unchecked.
- **Upkeep**: newest release, number of people who can publish, licence.
- **The name** (new npm, PyPI and Cargo packages): one that is a slip away from a much more popular package, such as `expres`, goes to review. The list of popular names comes with levi.
- **An agent reads the files** (npm, PyPI and Cargo), see below.
- **YARA** (npm, PyPI and Cargo, when installed): known malware in the package's files, see below.
- **GuardDog** (when installed, see below).

The rules are evaluated in order, and the LLM cannot override them:

| verdict | when |
|---|---|
| **block** | deny list; OSV `MAL-` / GitHub malware / Socket malware or critical supply-chain alert; version missing from the registry; npm's signature does not match |
| **hold** | no source answered (fail closed); Socket required but unavailable; version younger than `cooldownDays`, unless it fixes a severe vulnerability; a licence the policy does not allow |
| **review** | new install scripts, publisher or maintainer change, missing provenance, provenance that the current version has and the new one lacks, an attestation that does not verify or names another repository, startup or build code changed inside the package, a YARA match, GuardDog hits, a package that is not on the public registry, low Scorecard, Socket review alerts, unknown publish date, severe fix inside the cooldown |
| **allow** | none of the above |

Only **review** goes to the deps agent, which reads the evidence (and the package diff) and answers allow, hold or block. With [Trail of Bits' skills](optional-tools.md#trail-of-bits-skills) installed, it first reads their `supply-chain-risk-auditor`, on how to judge the evidence. A case flagged `needsHuman`, such as a severe fix inside the cooldown, an attestation that does not verify or a YARA match, always ends as **hold**. After an update is applied, the lockfile is diffed, and every added or changed transitive package goes through the same gate. If any of them is not allowed, the update is reverted. If the updated lockfile cannot be parsed, the update is held: its transitive changes cannot be checked.

## Add a package: `levi deps install`

`levi deps install <packages>` (or `levi deps add`) adds npm and PyPI packages to a project that uses npm, pnpm or uv: `zod`, `zod@4.1.5`, `-D vitest`, `pypi:httpx`. Without a version it takes the newest stable one that is past the cooldown.

1. The packages you name go through the gate.
2. levi resolves them on a branch that it throws away, and gates every package they add or change.
3. Only when all of them pass does it change your manifest and lockfile, and install. Otherwise nothing changes: exit code 3 on block, 2 on hold.

Install scripts never run, and Python packages without a wheel are refused, because building them runs their code. If the install fails, the manifest and lockfile are put back. Nothing is committed. `--dry-run` stops after step 2. It takes packages from the public registries only, and needs a lockfile in the directory (`-C <dir>` for another one). uv projects get an exact pin (`==`).

## An agent reads new packages

Advisories come after the first victims. So before you adopt a package, the `malware` agent reads its published files: what runs on install or import, what is hidden, and what is sent away.

```yaml
readPackages: new   # .levi/dep-policy.yaml. new: packages you add yourself, and every unclear case
                    # unclear: only those; off: never
```

- It can only make the verdict stricter: malicious is a **block**, suspicious or unreadable a **hold**. "Clean" changes nothing.
- It sees only the package, not your project. Files are renamed first, so that a `CLAUDE.md` in a package is not taken for instructions, and nothing is run.
- The package's code goes to the agent's provider. That code is public; packages that are not on the public registry are not read.
- If a second agent backend is set up, it is asked too when the first finds nothing, and the stricter answer counts. If it does not answer, levi says so and goes on with the first.
- Answers are kept in `~/.cache/levi` by content, so the same package is read once.
- Native code and very large packages are not read in full; levi names what was left out. An agent can be fooled, so the cooldown and the other sources stay.
- It costs money: two small packages came to $0.33 with Claude Code, both agents together. `--no-agent` skips it.

## YARA: known malware in the files

An agent cannot read compiled files. [YARA-X](https://github.com/VirusTotal/yara-x) can compare them with patterns of known malware, so levi scans every file of a package with the core rules of [YARA Forge](https://github.com/YARAHQ/yara-forge), chosen for few false alarms.

```bash
levi setup yara-x yara-rules   # run it again now and then: the rules are new every week
```

```yaml
yara: auto   # .levi/dep-policy.yaml. auto: when installed; on: what could not be scanned goes to review; off: never
```

- A match always ends as **hold**: no agent may clear it. If it is a false alarm, list the package under `trusted`, which also switches off its other risk signals.
- "No known malware" is a note, not an all-clear. Most of the rules are for Windows malware; few are for Linux or macOS, and new malware has no rule yet.
- The scan runs in the sandbox without network where there is one. Nothing in the package is run and nothing is uploaded.
- Not scanned: packages over 40 MB, archives inside a package, what a package downloads later, wheels for other systems than the one levi picks, and other ecosystems.
- In a trial on 2026-12-30, 74 popular npm and PyPI packages with 571 files that are not text gave no false alarm. It was not tried on real malware, only on a file made of one rule's patterns.
- The rules come from many authors under their own licences, named in the file. levi downloads them to your machine and does not ship them.

## Gate a branch or pull request: `levi deps diff`

`levi deps diff <base>` finds every package that was added or changed in any lockfile since the branch left `<base>`, and puts each through the gate. It covers changes made by colleagues and coding agents, including package names an agent made up. It exits 3 on block and 2 on hold, so CI fails on either.

```yaml
- uses: actions/checkout@<commit>
  with: { fetch-depth: 0, persist-credentials: false }
- run: levi deps diff origin/${{ github.base_ref }} --no-agent
```

- The policy is read from the **base** branch, so a pull request cannot relax its own gate.
- Held without asking anyone: packages from git or a registry other than the public one (unless `trusted`), a known version whose download address or hash changed, and lockfiles levi cannot read (`bun.lockb`) or has no malware and vulnerability sources for (`mix.lock`, `pubspec.lock`, `Podfile.lock`, `Package.resolved`).
- Also held: a manifest that asks for a package its lockfile does not have, or for a version the lockfile does not match. The next install would fetch that package without a check. The same goes for a new line in `requirements*.txt` without `==`, and a package from a URL. levi prints the package name, never the URL, which can hold a password.
- Exact versions in `pom.xml` and `build.gradle` are gated even without a lockfile. What they bring in is not, and levi says so.
- Manifests in test data and examples are listed, not checked.
- With `--no-agent`, unclear cases are held. Maintainer changes and edited `setup.py` or `build.rs` files are common, so expect some holds that need a look.
- Not covered: Gradle version catalogs (`libs.versions.toml`).

## Dependabot, with several agents: `levi dependabot`

Works through what Dependabot reports on github.com, with your own `gh` login: its alerts, and the pull requests it opened.

```bash
levi dependabot                       # this repository
levi dependabot --repo acme/shop acme/blog
levi dependabot --org acme            # every repository of an organisation
```

1. **Overview.** Alerts by severity, Dependabot's pull requests and their checks, and what is left for you: malware, packages without a fix, GitHub Actions, Docker. For an organisation, also the repositories where Dependabot alerts are switched off. `--dry-run` stops here. It clones and changes nothing.
2. **Questions**, before any work: which repositories, which test commands may run, and how many agents may work at the same time (3 unless you choose otherwise, at most 8).
3. **Work.** levi takes one version per package, the lowest that no open alert is about, or the version of Dependabot's pull request if that is higher. Every update goes through the gate above: coming from Dependabot counts for nothing. All allowed updates go on one branch per repository, and the tests run. If they pass, no agent changes any code. If they fail, each update is tried alone, and each one that breaks something gets its own agent, at the same time. Their work is then joined and tested again. What still breaks, or conflicts, is left out, with the reason.
4. **Result.** A table, and one last question: which branches to push as draft pull requests.

Useful options:

| option | effect |
|---|---|
| `--agents <n>` | how many agents at once, without asking |
| `--min-severity high` | only alerts from this level up, and no pull requests without such an alert |
| `--budget <usd>`, `--max-minutes <n>` | start no new agents after this; finished work is kept. The budget counts what agents report, and not all of them do |
| `--no-agent` | no agents: unclear updates are held, and updates that break the tests are left out |
| `-y`, `--pr` | do not ask; push the branches whose tests pass. Without a terminal and without `-y`, you only get the overview |

- **Your checkout is not touched.** Work starts from the default branch on GitHub. If this repository has been set up with `levi init`, the branch is made in it. All others are cloned into `~/.cache/levi/repos/`, and levi adds nothing to them.
- **Cloned code only runs in the bubblewrap sandbox**, without your home directory and tokens, but with network: package managers, installs and tests. Without bubblewrap, levi runs neither, so most updates there are left out. Each test command needs your approval once. `-y` does not give it; `--trust-repo-config` does.
- levi installs from the lockfile before testing (npm, pnpm, yarn, uv), without install scripts. For other ecosystems the test command must do it.
- levi never merges, closes or comments on Dependabot's pull requests, and never dismisses an alert. Dependabot normally closes its own once the update is merged.
- While a `levi/dependabot-…` pull request is open, that repository is skipped.
- `--org` needs an owner or security manager of the organisation. Others can name repositories with `--repo`.
- Reports and logs of runs over other repositories go to `~/.local/share/levi/dependabot/.levi/`, not into the current project, because they name private repositories. The text of a pull request is only about its own repository.

## Upkeep and licences

An old or one-person package gets a note beside the verdict, not a stop: many good packages are both. Licences are checked only when you set rules. In `.levi/dep-policy.yaml`:

```yaml
health:
  staleMonths: 24      # no release for this long counts as stale
  minMaintainers: 2    # fewer people who can publish than this gets a note
  review: false        # true: send such updates to review
licenses:
  allow: []            # e.g. [MIT, Apache-2.0, "BSD-*"]; empty: all but the denied ones
  deny: []             # e.g. ["AGPL-*", "GPL-*"]
```

A denied licence is held. `MIT OR GPL-3.0-only` passes if one side is allowed. A licence levi cannot read goes to review when `allow` is set, and is a note otherwise. Packages in `trusted` skip these checks. With `requireProvenance`, an attestation that could not be verified also goes to review.

## Are we affected? `levi deps search`

Give it package names from an advisory: `name`, `name@version`, `'name@>=1.2 <2'`, `npm:name`, `@scope/*` or a purl, or a list with `--file`. Ranges can be written as npm, Python, Ruby or Maven write them. Put them in quotes, because `<` and `>` mean something else to your shell. It looks in every lockfile and SBOM (CycloneDX or SPDX JSON) of the project, and of other directories with `--repo`. Nothing is sent anywhere. Exit code 2 means found, 0 means not there, and 1 means that a "no" would not be certain, because a lockfile is missing or cannot be read, or a version cannot be compared with the range (a git commit, for example). Hex, Pub, CocoaPods and Swift lockfiles are searched too.

`levi deps sbom <old> [new]` lists what was added, removed and changed between two SBOMs. Without `[new]` it compares with the lockfiles.

`levi deps sbom-sign <file> --key <key>` signs an SBOM with an SSH key, as git does for commits. `sbom-verify` checks it against a list of people you trust, one `name key-type key` per line, and exits 3 if the signature does not hold. Nothing is sent anywhere. In GitHub Actions, `actions/attest-sbom` is the better choice: it needs no key.

## A package turned out to be bad: `levi incident` and `levi watch`

`levi incident <advisory or package>` takes a `MAL-`, `GHSA-` or `CVE-` id, or a package as in `levi deps search`. It says:

- whether the package is in a lockfile now, or was in one earlier on this branch, and in which commits it came and went;
- for malware: which secrets the GitHub workflows that install packages could read, by name, so you know what to replace;
- what to do: the version to go back to, or the one with the fix.

It exits 2 when the package is or was here, and 1 when a "no" is not certain, for example with a lockfile levi cannot read. It changes nothing. It cannot see what was installed on somebody's computer without being committed.

`levi watch` asks OSV whether any version in your lockfiles is reported as malware. It takes seconds and is meant for every day. It exits 3 on malware and 1 when a lockfile or a report could not be read; a manifest without a lockfile is mentioned only. `levi ci init --daily` runs it on GitHub.

Both take `--repo <dir…>` and `--json`. They send package names and versions to osv.dev, nothing else.

## Optional: GuardDog and Safe Chain

GuardDog is used when it is installed (`levi setup guarddog`). Safe Chain is off by default, and levi does not install it. In `.levi/dep-policy.yaml`:

```yaml
guarddog: auto    # auto: when installed; true: failed scans go to review too; false: never
safeChain: true   # Aikido Safe Chain: https://github.com/AikidoSec/safe-chain
```

- [GuardDog](https://github.com/DataDog/guarddog) scans the code and metadata of npm, PyPI, Go, Cargo and RubyGems packages. It looks for what malicious packages do, such as reading keys, sending data out or hiding code. A risk score above 5 out of 10 goes to review; it never blocks.
  - For npm, PyPI and Cargo it scans the file levi downloaded, in GuardDog's own sandbox. For Go and RubyGems it downloads the package itself, which failed on our test machine (GuardDog 3.2.0, kernel 7.2).
  - For an update only risks count that the version in use does not have, or a higher score.
  - Expect false alarms for new packages: on 2026-12-30, 9 of 67 popular packages scored above 5, among them `setuptools`, `pyyaml` and `esbuild`. An imitation of a package that steals keys scored 8.
- [Safe Chain](https://github.com/AikidoSec/safe-chain) checks downloads for malware while levi applies updates with npm, pnpm, yarn, bun, uv or poetry. If it is turned on but missing, the update is held. So is a `uv` update that has to build a source package, and every Poetry update, because those run in a sandbox without Safe Chain. To protect your own installs, set it up in your shell as its README describes.
