# Supply-chain security: other tools, and where levi stands

Researched 2026-12-24. Product claims come from the vendors' own pages or third-party blogs, and only Cryptogrep was tried. The five gaps this report found were closed in levi the same day; see "The five gaps". A second pass compared levi with four published guides; see "Measured against four guides".

## Summary

levi's strength is the **update gate**: several evidence sources, a 7-day cooldown, a fail-closed deterministic verdict, and the same gate on every transitive change. Its weakness was **everything it did not initiate**: a dependency added by a developer or coding agent, the contents of non-npm packages, and agent tooling. levi now checks those. It still does not control installs on a laptop, watch a project between runs, or approve agent skills by content; see "Still open".

## The 2026 threat picture

- Self-spreading worms (Mini Shai-Hulud from late April, ChainDrop in August) stole CI and registry credentials, then republished victims' packages.
- Some poisoned releases carried **valid provenance** because the project's own pipeline built them ([SLSA's analysis](https://slsa.dev/blog/2026/05/mini-shai-hulud-what-slsa-can-and-cannot-do), [Unit 42](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)).
- Execution is not only npm install scripts: PyPI `.pth` hooks and import-time code, and Cargo `build.rs`, were reported too ([Phoenix](https://phoenix.security/accelerating-supply-chain-attacks-npm-pypi-vsx-ai-enabled-2026/), vendor blog).
- AI tooling is a target: malicious agent skills and MCP servers ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-skill-supply-chain-attacks-20260624-csa/)), and hallucinated package names registered by attackers ([Trend Micro](https://www.trendmicro.com/vinfo/tr/security/news/cybercrime-and-digital-threats/slopsquatting-when-ai-agents-hallucinate-malicious-packages)).

## Other solutions

| Tool | What it does | Relation to levi |
|---|---|---|
| [Socket Firewall Free](https://docs.socket.dev/docs/socket-firewall-free) | Wraps npm, yarn, pnpm, pip, uv, cargo and blocks known malware at install. Unscanned versions are not blocked. | No install-time control for your own installs; levi suggests one |
| [Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) | Free wrapper for npm and Python installers, with a 48-hour minimum package age by default | Optional: levi applies updates through it (`safeChain: true`) |
| [Datadog GuardDog](https://github.com/DataDog/guarddog) | Static and metadata heuristics on package code; also Go, Rust, Ruby, Actions and VS Code extensions. Findings are indicators, not proof. | Evidence source in the gate when installed (`levi setup guarddog`) |
| [Dependabot](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference) | Update PRs; 3-day default cooldown for version updates; alerts [assignable to AI agents](https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation/) and [malware alerts](https://github.blog/changelog/2026-07-28-dependabot-alerts-on-malicious-packages-across-more-ecosystems/) | levi's gate is stricter; Dependabot runs unattended |
| [Renovate](https://docs.renovatebot.com/key-concepts/minimum-release-age/) | Update PRs with configurable minimum release age | Same |
| [Endor Labs](https://www.endorlabs.com/learn/ai-vulnerability-remediation) | Call-graph reachability plus remediation agents (vendor claim) | levi shows whether vulnerable Go code is called and whether your code imports a vulnerable npm package. For other languages an agent traces the path; that is no call graph |
| [Harden-Runner](https://www.softwareseni.com/hardening-github-actions-workflows-from-mutable-tags-to-runtime-monitoring/) | Monitors and can block CI network egress | `levi ci init --harden-runner` adds it, in audit mode, to the workflows levi writes |
| [GitHub Actions lockfiles](https://docs.github.com/en/actions/how-tos/secure-your-work/lock-workflow-dependencies) | Pins actions and their dependencies to commits in `actions.lock` | Read: locked actions are not reported as unpinned |
| npm 12 | [Dependency install scripts, git and remote dependencies are off by default](https://github.blog/changelog/2026-07-08-npm-install-time-security-and-gat-bypass2fa-deprecation/) | levi reports missing or weakened settings |
| [Trail of Bits Cryptogrep](https://github.com/trailofbits/cryptogrep) ([announcement](https://x.com/trailofbits/status/2135710875159843127)) | Inventories cryptography use (9 languages, 26 libraries) and flags quantum-vulnerable algorithms; CycloneDX output (SARIF only in releases after 1.0.0); MIT | Optional scanner in levi |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | Scan agent skills; both Apache-2.0, with static modes and SARIF output | levi has its own pattern checks for skills; it does not run these |
| [gh-secure](https://github.com/GitHubSecurityLab/gh-secure) (GitHub Security Lab) | Shows and switches on security settings of a GitHub repository; version 2 also looks for publishing jobs without provenance; MIT | Optional check in levi (`scanners.ghSecure`), read-only |
| [SLSA 1.2](https://slsa.dev/spec/v1.2/tracks) | Build and source integrity levels | levi reviews an update that loses provenance, and verifies attestations of npm and PyPI packages and of images (GitHub builds; for npm also GitLab) |

## Coverage by stage

| Stage | levi today | Status |
|---|---|---|
| Choosing a package | `levi deps check <purl>` when someone remembers to run it; advice in `AGENTS.md` (`src/context/pack.ts`). Names that are not on the public registry are sent to review as misspelled, made up or private, and so are names close to a popular one (`src/deps/names.ts`). | Partial |
| Installing | Scripts disabled for levi's own updates, optionally through Safe Chain (`src/deps/apply.ts`); settings checked (`src/detect/package-managers.ts`); lockfiles, frozen installs, hashes and package indexes checked (`src/detect/install-checks.ts`) | Partial |
| Updating | Gate, cooldown, transitive diff (`src/deps/gate.ts`, `src/commands/deps.ts`). `uv lock` can still build sdists. | Has |
| Reviewing others' changes | `levi deps diff <base>` (`src/commands/deps-diff.ts`) | Has |
| Package contents | An agent reads new and unclear npm, PyPI and Cargo packages (`src/deps/malware.ts`); `package_diff`; startup and build code compared (`src/deps/contents.ts`); optional GuardDog. Native code is only compared with YARA rules for known malware (`src/deps/yara.ts`). | Has |
| Building in CI | Line-based rules plus zizmor (`src/detect/cicd.ts`), `actions.lock` recognised (`src/detect/actions-lock.ts`); image digests checked; an agent reviews the pipelines (`levi ci review`); runtime monitoring only through Harden-Runner, optional | Partial |
| Publishing | With gh-secure 2.x: immutable releases and publishing jobs without provenance (`src/scanners/gh-secure.ts`). Stored registry tokens (`src/detect/publish-checks.ts`); versions without a tag (`src/scanners/releases.ts`, optional). | Partial |
| Inventory | CycloneDX SBOM through trivy (`levi context --sbom`); compared and searched (`levi deps sbom`, `levi deps search`); signed with an SSH key (`levi deps sbom-sign`) | Has |
| Incident response | OSV `MAL-` findings, known-exploited vulnerabilities first, and leaked secrets in git history (`--history`); search for named packages across directories (`levi deps search`); when a bad package came and went, and which CI secrets it could read (`levi incident`); daily check (`levi watch`). No search for other indicators | Partial |
| Agent tooling | Inventory and pattern checks (`src/detect/agent-tooling.ts`); approval by content, with an agent that reads each one (`levi tooling approve`); model files (`src/detect/model-files.ts`). The home directory is not covered. | Partial |
| levi's own tools | Cooldown, checksums, cosign where available (`src/setup/tools.ts`) | Has |

## The five gaps

All five are now in levi. What each does, and what it still misses:

1. **Dependency changes made by others.** `levi deps diff <base>` gates every added or changed package in every lockfile, with the policy taken from the base branch. It also holds known versions whose download address or hash changed. It holds a manifest that changed without its lockfile, and lockfiles it cannot check.
2. **Package-manager and CI hardening.** `levi scan` reports missing or weakened release-age, install-script and git-dependency settings for npm, pnpm, yarn and uv, suggests an install firewall, and accepts actions pinned in `actions.lock`. `levi doctor --package-settings` shows the settings in your home directory.
3. **Trust downgrades.** An update goes to review when the current version has provenance and the new one does not. A poisoned release with valid provenance still passes this check, so the cooldown stays.
4. **Package contents beyond npm.** `package_diff` covers PyPI and Cargo, and new or changed `.pth`, `setup.py`, `sitecustomize.py` and `build.rs` files go to review. GuardDog is an optional evidence source. For a new package only startup files are flagged, because `setup.py` and `build.rs` are common.
5. **Agent tooling.** `levi scan` lists MCP servers, skills, hooks, instructions, tasks and extension recommendations with content hashes, and flags unpinned servers, download-and-run steps, hidden text and instructions aimed at agents. Extensions are listed, not judged.

### What was tested

- **Against live registries:** `levi deps diff` in a scratch repository, and content comparison for real PyPI and Cargo packages. With `--no-agent`, routine updates such as `requests` 2.32.3 to 2.32.4 were held because `setup.py` changed, so expect some holds that need a person.
- **On real repositories, read-only:** the package-manager and agent-tooling checks.
- **With the real program:** GuardDog 3.2.0 on npm and PyPI packages, and YARA-X.
- **With stand-ins only:** Safe Chain and gh-secure. Their integrations follow the projects' documentation and source, but none of the real tools has been run with levi.
- **From documentation only:** `actions.lock`, which was not tried on a repository that uses it.

## Measured against four guides

Read on 2026-12-24: [Wiz's best practices](https://www.wiz.io/academy/application-security/software-supply-chain-security-best-practices), [CISA/ESF, *Securing the Software Supply Chain: Customer*](https://www.cisa.gov/sites/default/files/2023-01/ESF_SECURING_THE_SOFTWARE_SUPPLY_CHAIN_CUSTOMER.PDF), [Safeguard's post-breach hardening](https://safeguard.sh/resources/blog/post-breach-supply-chain-hardening) and [OWASP's cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html). Wiz and Safeguard are vendors. The CISA document is the customer part of a series of three, so much of it is about buying software.

| # | What the guides ask for | Asked for by | levi today | Status |
|---|---|---|---|---|
| 1 | Secrets in git history | Safeguard | `levi scan --history` | Closed |
| 2 | Known-exploited vulnerabilities first | Wiz, OWASP | Findings on CISA's KEV list are critical (`src/knowledge/kev.ts`) | Closed |
| 3 | Lockfile enforcement | Safeguard, OWASP | Missing lockfiles, unfrozen installs, missing hashes (`src/detect/install-checks.ts`) | Closed |
| 4 | Dependency confusion setup | Wiz | Extra indexes, unsafe index strategies, unscoped private npm packages | Closed |
| 5 | Base images pinned by digest; built images scanned | Wiz, OWASP, CISA | Dockerfile and `docker://` digests checked; `levi scan --image` | Closed |
| 6 | Using the SBOM: compare, verify, search | CISA, Wiz, OWASP | `levi deps search`, `levi deps sbom`, `levi deps sbom-sign`, coverage in `levi report --progress` | Closed |
| 7 | Verifying signatures and provenance | CISA, OWASP | npm's signatures, and attestations of npm and PyPI packages and images built on GitHub, and of npm packages built on GitLab (`src/deps/verify.ts`) | Closed, except other builders |
| 8 | Dependency health and licence | Safeguard, OWASP, CISA | Stale and one-person packages, licence rules, publisher changes for npm and Cargo (`src/deps/health.ts`) | Closed |
| 9 | Publishing safely, and spotting releases you did not make | Safeguard, OWASP | Stored tokens in CI; versions without a tag or provenance (`scanners.releases`, optional); tokens in the CI system's settings, by name (`scanners.github`, `scanners.gitlab`, optional) | Closed |
| 10 | Build isolation: egress, short-lived runners, build inputs | Safeguard, OWASP, CISA | Self-hosted runners on pull requests; `init` and `secure` name tools | Use an existing tool |
| 11 | Repository controls: required review, access | OWASP | Required reviews and checks, access, deploy keys, workflow token (`scanners.github`, `scanners.gitlab`, optional) | Closed |
| 12 | Progress measures: time to fix, freshness, SBOM coverage | Safeguard | `levi report --progress` | Closed |
| 13 | Monitoring between runs | All four | Runs only when started; `init` and `secure` name tools | Use an existing tool |

What is left of these is in `TODO.md`.

**Not levi's job:** contracts, supplier ownership, training, MFA, key rotation, network monitoring, penetration tests and runtime detection. The guides ask for these too, but a code scanner cannot do them for you.

**What was tested.** Rows 5 to 12 ran on real data: `postgres:17` for the image scan, real npm and PyPI packages for signatures (good and tampered), and a clone of sigstore-js for releases, search, SBOM and progress. That run found four versions without a tag; all have provenance, so a failed tagging step is more likely than an attack. `scanners.github` ran without admin rights only, where it could read almost nothing; the rest of it was tested with stand-in answers. The follow-ups ran on real lockfiles, two npm packages built on GitLab, the image `ghcr.io/astral-sh/uv`, a Go module with called and uncalled vulnerabilities, and three uv projects. The GitLab query was accepted by gitlab.com without a login; what a maintainer sees was tested with stand-in answers. Rows 1 to 5 ran on a scratch repository with the installed gitleaks (an older one, through its `detect` command), osv-scanner, trivy, zizmor 1.33.1 and the live CISA list, and the install and image checks on a copy of levi itself. The `gitleaks git` command of newer versions was tested with a stand-in only.

## Related change: public-facing or internal

`levi init` now establishes who can reach the system, because that changes how findings and threats are rated. It looks for load balancers, tunnels, DNS records, public IPs and VPNs in deployment files (`src/detect/exposure.ts`), has the threat-model agent check them, and asks you. `--exposure` sets it directly. If it stays unknown, a web service is rated as public. The agent and interview steps have not been tried live.

## Cryptogrep

Added to levi as an optional scanner (`scanners.cryptogrep`, off by default); tried with cryptogrep 1.0.0, which has no SARIF output, so levi reads its JSON. This is not a supply-chain defence; it answers "where do we use cryptography?" for post-quantum migration. levi runs it for a CycloneDX inventory and, with policy files, turns violations into findings. It needs Python 3.11+, only recognises catalogued libraries, and downloads language grammars on first run.

## Scanning skills for malware

**The campaign** ([The Hacker News post](https://x.com/TheHackersNews/status/2135389424481628309), [JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)): about 9,100 to 10,000 malicious skills on skills.sh, depending on the count. Skill instructions tell the agent to run a bundled helper that decodes and executes hidden code, chiefly to steal credentials on Windows. [Vercel delisted](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh) the surge.sh sources; GitHub ones were still appearing.

**No scanner is enough on its own.** [Trail of Bits bypassed every scanner they tested](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/), using padding, instructions hidden in a `.docx`, poisoned `.pyc` files and plausible-looking justifications. Their advice is curated sources and pinned versions.

**What levi does now.** `levi scan` lists the project's skills, hooks and MCP servers with content hashes, and flags download-and-run, decode-and-run, hidden text, attempts to override instructions, and files that cannot be reviewed (bytecode, binaries, archives, `node_modules`). It never runs a skill's code. A clean result does not mean a skill is safe. `levi tooling approve` has an agent read each one and records what you approve by content, so a later change is reported.

If you installed skills from skills.sh, also check their source addresses against Vercel's bulletin and JFrog's host list; levi does not do this for you.

levi can also install [Trail of Bits' skills](https://github.com/trailofbits/skills) for its own agents (optional). That is a curated source, in line with their advice above.

## Socket, StepSecurity, Aikido and 0security

Compared in December 2026, from their public pages (vendor claims, not tested). Socket's home page and documentation did not load, so only its features page was read; 0security has no clear list of what its agents do.

| What they offer | levi |
|---|---|
| [Socket](https://socket.dev/): reads package contents, flags look-alike names, reachability | The `malware` agent, the name check and the `reachability` agent; Socket's own alerts with a key |
| [StepSecurity](https://www.stepsecurity.io/): watches what CI jobs contact | `levi ci init --harden-runner`, and `levi ci review` for the design of the pipelines |
| [Aikido](https://www.aikido.dev/): malware feed, install protection | `levi watch` with OSV; Safe Chain as an option |
| [0security](https://github.com/0sec-labs/0security): agents that look for ways in; checks of AI model files | Agents only for pipelines, and only by reading; model files with `scanners.modelFiles` |

Left to others on purpose: install firewalls, control of laptops, protection of running systems, penetration tests, hosted registries and patched copies of libraries.

## Still open

Suggested order; the first is the most useful. `TODO.md` has these too, with the smaller follow-ups.

1. **Look beyond the project.** Cover skills and MCP servers in the home directory, on request.
2. **Known indicators.** Check skills against hosts and file hashes from published research, such as JFrog's report.
3. **Second opinion on skills.** Optionally run SkillSpector (`--no-llm`) or Cisco skill-scanner. A finding blocks; a clean result never approves.

Earlier entries now in levi: publishing checks, incident search and approval of skills by content.

Lower priority: call graphs beyond Go for packages (large effort; an agent traces paths instead, with CodeGraph's call graph of your own code where it is installed).

## Limits of this research

- The skill scanners were not run; their details come from their repositories and posts. JFrog's indicators were partly read through an automated summary, so check them against the source before using them in code.
- Snyk, Phylum's successors, OpenSSF Scorecard, Sigstore, NIST SSDF and OWASP's CI/CD list were in the plan but not researched against current sources. Copilot Autofix's dependency features could not be confirmed.
- levi's side comes from reading the code and README.
- Only the four guides above were used as a checklist. NIST SSDF, SLSA and the developer and supplier parts of the CISA series were not, so there may be gaps this list misses.
- The CISA PDF was read as page images, because its text could not be extracted.
