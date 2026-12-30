# Optional tools

Part of the [levi README](../README.md).

None of these is needed to run levi. The scanners and agents it does need are under [Install](../README.md#install).

## The code index

Agents can ask about the structure of your code instead of reading and searching everything. All of it runs on your machine; the answers go to the agent, like any code it reads.

| tool | question | comes from |
|---|---|---|
| `search_structure` | where does code of this shape occur, e.g. `$REQ.headers[$H]`? | opengrep or semgrep, which scans need anyway |
| `callers`, `impact` | who calls this function, and what depends on it? | [CodeGraph](https://github.com/colbymchenry/codegraph) (MIT), used by default when installed: `levi setup codegraph` |
| `trace_dataflow` | can the value on this line reach that line? | [Joern](https://joern.io) (Apache-2.0), off by default |

CodeGraph and Joern run only on Linux and only in bubblewrap, without network and without your home directory. They get a copy of the source files that git does not ignore. The index is kept in `~/.cache/levi/index`, never in the project, and is made again when the code changes; levi deletes old ones. CodeGraph's telemetry is off. `levi scan` builds the index before its agents start. If that fails, levi says so and the agents read and search as before.

`levi setup joern` installs Joern and switches it on in your own settings (`~/.config/levi/config.yaml`). A plain `levi setup` leaves it out, because it is a download of about 1.8 GB. It needs `unzip`, Java 21 or newer, about 4.6 GB of free disk space while it installs, and up to 4 GB of memory when it runs. levi checks the first three before it downloads, applies the cooldown and the SHA-256 check, and removes older Joern versions that it installed. To choose per project, in `.levi/config.yaml`:

```yaml
codeIndex:
  codegraph: true   # default
  joern: true       # default: false
```

`LEVI_CODE_INDEX=off` turns off CodeGraph and Joern for one run.

## Cryptography inventory: cryptogrep

[cryptogrep](https://github.com/trailofbits/cryptogrep) (Trail of Bits, Python 3.11+) lists where the code uses cryptography, for post-quantum migration and audits. `levi setup` does not install it. Pin a release that has passed your cooldown, for example 1.0.0: `uv tool install git+https://github.com/trailofbits/cryptogrep@35aabe3d7b453e6f97eee87a0be496cab18b6174`. Then, in `.levi/config.yaml`:

```yaml
scanners:
  cryptogrep:
    enabled: true
    policies: []   # e.g. a copy of cryptogrep's policies/quantum-vulnerable.json in your repo
```

`levi scan` writes `.levi/private/reports/crypto-inventory.cbom.json` (CycloneDX). With `policies`, only violations become findings.

## Security settings on GitHub: gh-secure

[gh-secure](https://github.com/GitHubSecurityLab/gh-secure) (GitHub Security Lab, MIT) is an extension for `gh`. levi does not install it. Both releases so far are marked as pre-releases; to pin the older one: `gh extension install GitHubSecurityLab/gh-secure --pin v0.1.0`. Then, in `.levi/config.yaml`:

```yaml
scanners:
  ghSecure: true
```

`levi scan` then reports, as `github.*` findings, when these are off: branch protection, secret scanning push protection, Dependabot alerts and security updates, code scanning, private vulnerability reporting (public repositories) and, with gh-secure 2.x, immutable releases and build provenance.

- **levi only reads.** It runs `gh secure status` and nothing else. Run by yourself without `status`, `gh secure` changes the repository's settings, so preview with `gh secure --dry-run` first. levi's fix commands do not touch these settings.
- It uses your `gh` login and asks GitHub about the repository that `gh repo view` finds for the project; github.com only.
- Settings that cannot be read are listed as such, not reported as off. gh-secure before 2.0 cannot tell the two apart, so levi uses it only if you are an admin of the repository.

## Who can change the code on GitHub, and releases you did not make

Both are off by default:

```yaml
scanners:
  github: true     # needs gh, signed in
  releases: true   # sends the names of your public packages to npm, PyPI and crates.io
```

- `github` reports a default branch that needs no approving review or no passing check, outside collaborators who can push, more than five admins, deploy keys that can push, and a workflow token that can write or approve. It only reads, on github.com. Rules are readable for everyone; the rest mostly needs admin rights. What cannot be read is listed, not reported as fine. Reports give numbers, not account names.
- `releases` compares the versions of your own packages with the tags on `origin`. It reports a version without a tag, and an npm version without provenance when earlier ones had it. It skips packages marked private, packages whose registry page names another repository, and projects that do not tag most releases. A reported version can be harmless, for example when the tagging step failed: check who published it.

## The Opengrep skill

levi ships a copy of [opengrep/skills](https://github.com/opengrep/skills) (MIT) in `skills/`. Its agents can list and read it as guidance on searching code and writing rules; levi runs nothing in it. `LEVI_SKILLS=off` hides it.

## Trail of Bits skills

`levi setup --trailofbits-skills` downloads [trailofbits/skills](https://github.com/trailofbits/skills/tree/main/plugins) (CC BY-SA 4.0) at a pinned commit into `~/.local/share/levi/skills/`. levi's agents (chat, threat model, verify, fix, review, dependencies, plan, upgrade) can then list and read them. For `levi deps`, the agent that judges unclear updates first reads `supply-chain-risk-auditor`; levi's gate still decides first, and the skill cannot turn a block into an approval. The agent that reads a package's files for malware gets no skills. They are read as guidance only, and levi runs none of their scripts. To stop using them, delete that directory, or set `LEVI_SKILLS=off`, which also hides the Opengrep skill. This does not install them into Claude Code itself.

## Security knowledge from Tariff

[Tariff](https://github.com/imposeCosts/tariff) is imposeCosts' open security knowledge server: OWASP (ASVS 5.0, the Top 10s, Cheat Sheets, WSTG, MASVS), MITRE CWE, CAPEC and ATT&CK, NIST 800-53, CSF and SSDF, policy templates, and continuously updated CVE records, CISA KEV, EPSS and OSV advisories. Point levi at one and:

- agents get `tariff_*` tools, scoped by role like every other tool, to look up and cite standards instead of recalling them: `tariff_search`, `tariff_get`, `tariff_related` (CWE → ASVS requirements, Top 10, Cheat Sheets, CAPEC), `tariff_requirements`, `tariff_vuln` (a CVE with KEV and EPSS, or a package version as a purl) and `tariff_policies` (threat model and plan only). The test writer gets none.
- the fix and review agents look up the finding's CWE and read the prevention part of its OWASP Cheat Sheet. Long sheets are read by section.
- the dependency gate adds Tariff as a sixth evidence source: a malicious-package report blocks the update, and a target version hit by a known-exploited CVE goes to review. A Tariff without package data (or with stale data) does not count as an answer.

Run one locally (from `imposeCosts/tariff`):

```bash
docker compose -f docker-compose.test.yml up --build -d                    # guides, KEV, EPSS: about a minute
docker compose -f docker-compose.test.yml --profile vulns up -d            # plus every CVE and OSV advisory: a few GB
```

Then tell levi where it is, in `~/.config/levi/config.yaml`:

```yaml
knowledge:
  tariff:
    url: http://127.0.0.1:8787   # or https://… for a hosted one
```

or for one run: `LEVI_TARIFF_URL=http://127.0.0.1:8787 levi secure` (`LEVI_TARIFF_URL=off` turns it off). `levi doctor` shows whether it is reachable and which of its sources are stale.

Over Tariff's rate limit (120 requests a minute by default), levi waits and tries again. For your own server, raise it: `TARIFF_RATE=6000 TARIFF_BURST=1000 node dist/cli.js serve --http 127.0.0.1:8787`.

What leaves your machine: search words, ids (CWE-89, CVE-…) and package names and versions, never code. Only you choose the server: the setting is read from the environment and your user config, never from the repository's `.levi/config.yaml`, because a server picked by a repository's author would learn which packages and weaknesses you look at. Plain `http` is accepted only for localhost. Tariff's answers are third-party text, so they reach the agent inside `<untrusted>` blocks like everything else it reads.

## Live CVE triage from cve-mcp-server

[cve-mcp-server](https://github.com/mukul975/cve-mcp-server) is a third-party MCP server that looks CVEs up live. It adds what Tariff does not have: public exploits (GitHub, Exploit-DB, Nuclei) and advisories from Microsoft, Red Hat and Ubuntu. Install it from the reviewed commit. **Do not use `uvx` or `pip install cve-mcp-server`: that name on PyPI is an unrelated project.**

```bash
git clone https://github.com/mukul975/cve-mcp-server ~/tools/cve-mcp-server
cd ~/tools/cve-mcp-server
git checkout 94dcec712aa30c7196945ac659644b5f0e5c23e0   # v0.2.0
uv sync --frozen --no-dev
```

Then name the program in `~/.config/levi/config.yaml`, with its full path, and run `levi doctor`:

```yaml
knowledge:
  cveMcp:
    command: [/home/you/tools/cve-mcp-server/.venv/bin/cve-mcp]
    # extraTools: [search_cves, shodan_host_lookup]   # for levi chat only
```

- The threat model, verify, dependency, plan, upgrade and chat roles get `cve_triage`, `cve_exploits`, `cve_advisories`, `cve_lookup`, `cve_timeline` and `cve_attack`. These take a CVE id and nothing else. levi's gates and severities do not use them.
- `extraTools` adds the server's other tools to `levi chat`, one by one: `search_cves`, `check_package_vulns`, `scan_dependencies`, `scan_container_packages`, `check_ip_reputation`, `shodan_host_lookup`, `passive_dns_lookup`, `get_domain_intel`, `check_url_safety`, `lookup_file_hash`, `lookup_malware_family`, `check_ransomware_intel`, `scan_repo_secrets`. They send package names, addresses, domains, hashes or search words to more services.
- **Missing data is not "low risk".** When the server cannot reach a source it counts it as zero: offline, v0.2.0 rates Log4Shell 0/100 and "not in KEV". levi removes such scores and marks the answer `INCOMPLETE`.
- The server runs as you, outside the agent sandbox. It gets none of your environment's keys: put optional ones (`NVD_API_KEY`, `GITHUB_TOKEN`, …) in a `.env` file in its directory. It logs the ids it looks up in `~/.cve-mcp/audit.log`.
- The command is read only from your user config, never from a repository's. `LEVI_CVE_MCP=off` turns it off for one run.

## Estimates from a local decision model

A decision model answers yes/no questions with a number between 0 and 1 and writes no text. levi can ask one that runs on your CPU:

- how likely each file is to have a vulnerability, and each finding to be real (`levi scan`);
- how likely a fix is complete, shown in the pull request (`levi fix`, `levi secure --apply`).

**The numbers are uncalibrated.** They are the model's raw scores: "72%" does not mean that 72 of 100 such fixes work. In [our test](../EVALS.md#the-decision-model) the suggested model could not tell vulnerable code from fixed code. It ranked real fixes above obviously wrong ones, but more than half of the fixes that we had simply reversed still got over 50%.

So the estimates decide nothing. No finding is closed or rated by them, no file is skipped, and no patch is accepted or rejected.

levi talks to `llama-server` from [llama.cpp](https://github.com/ggml-org/llama.cpp/releases) (build b13377 or newer), which you install and start yourself. `levi setup` does not install it, because its programs are only in releases marked as pre-release.

```bash
llama-server -hf LiquidAI/d1-2B-GGUF:Q4_K_M --no-mmproj --host 127.0.0.1 --port 8031 -np 1 -c 8192 -b 8192 -ub 8192
```

The first start downloads 1.1 GB. Then, in `~/.config/levi/config.yaml`:

```yaml
decisions:
  enabled: true
  # url: http://127.0.0.1:8031
  # order: true        # agents read and verify first what the model rates highest; off by default
  # maxFiles: 40       # files estimated per scan; 0 for none
  # maxSeconds: 120    # per scan, for files and again for findings
```

`levi doctor` shows whether it answers.

- **Speed:** a question took 4.3 s in the middle and over 16 s for the slowest 5% on a laptop (Core i5-1235U). Answers are kept in `~/.cache/levi/decisions`, so unchanged code is not asked about again.
- **`order: true`** can move a file up in the queue, never down, and sorts findings only within one severity. Code can be written to get a low score.
- **Your code stays on this machine.** levi accepts only an address of this machine, and reads these settings only from your own config, never from a repository's.
- **Without the server** levi says so once and works as usual. `--no-verify` asks nothing.
- **Licence:** d1-2B is under the LFM Open License v1.0, which does not allow commercial use by companies with 10 million US dollars or more in yearly revenue. Other decision models that `llama-server` offers at `/v1/systemone` should work too, such as `ggml-org/NVIDIA-Nemotron-3.5-Decision-8B-GGUF` (Apache-2.0, 5.8 GB). We have not tried it.

## Installing opengrep by hand

opengrep is the SAST engine levi prefers: an open fork of semgrep that runs fully offline. Its [install guide](https://github.com/opengrep/opengrep/blob/main/INSTALL.md) offers a script and release binaries for Linux (x86_64, aarch64) and macOS (x86_64, arm64). There is no Homebrew formula.

```bash
# Script: installs to ~/.opengrep/cli/<version>/ with a ~/.opengrep/cli/latest link,
# and links ~/.local/bin/opengrep when that directory exists and is writable.
curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash

# Pin a version, and refuse to install unless cosign verifies the signature:
curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash -s -- -v v2.1.0 --verify-signatures
#   -l lists the latest versions; -h shows help

# If ~/.local/bin is not used, add the install to PATH:
export PATH="$HOME/.opengrep/cli/latest:$PATH"
```

The script checks the cosign signature only if `cosign` is installed (otherwise it warns and installs anyway, unless `--verify-signatures` is given), and it does not check a SHA-256. To do it by hand, download `opengrep_<os>_<arch>` plus its `.sig` and `.cert` from the [releases page](https://github.com/opengrep/opengrep/releases), compare the SHA-256 with the one shown there, and run:

```bash
cosign verify-blob --cert opengrep_linux_x86.cert --signature opengrep_linux_x86.sig \
  --certificate-identity-regexp "https://github.com/opengrep/opengrep.+" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" opengrep_linux_x86
```

`levi setup opengrep` does all of this, and also applies the 7-day cooldown.
