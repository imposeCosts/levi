# Scanning: how `init` and `scan` behave

Part of the [levi README](../README.md).

## How `levi init` sets a project up

`init` first asks how to set the project up:

| mode | what happens |
|---|---|
| agent, then interview (default, `--mode guided`) | the agent reads the code and drafts the threat model and the profile (who can reach the system, what data it handles, auth, where it runs, ASVS level); you confirm or correct its answers and drop threats that don't apply |
| auto (`--mode auto`, `--no-interview`, no terminal) | the agent does all of it and asks nothing; `threat-model.md` notes that the profile is the agent's reading and not yet confirmed, so run `levi init --mode interview` later to confirm it |
| interview only (`--mode interview`, `--no-agent`, no agent backend at a terminal) | you answer the questions and no agent runs |

`init` detects the test command (`fix.testCommand`) and, where it can, a command that runs single test files (`fix.regressionTests.fileCommand`, e.g. `["node","--test","{files}"]`). Check both in `.levi/config.yaml`, because the fix gates rely on them. Pass earlier reports with `--report [kind:]path` (kinds: `pentest`, `bug-bounty`, `agentic`, `audit`, `other`). Re-running `init` keeps your answers and never overwrites the config; the agent never overrides a profile you confirmed.

The agent also gets the commits in your git log that look like security fixes. With `gh` installed, levi asks GitHub for the security advisories that your repository published, and adds those. When the draft has entry points that no threat names, the agent is asked once more about them.

## Public-facing or internal?

`levi init` works out who can reach the system, because it changes how findings and threats are rated. It looks for load balancers, ingresses, tunnels, DNS records, public IPs and VPNs in the deployment files, asks the threat-model agent to check them and give its reasons, and in the interview asks you: public-facing, or internal / behind a VPN? Each entry point gets its own answer, since a public API and an internal admin page can share a codebase. The result and what it rests on are in `threat-model.md`.

If nothing settles it, levi says so and rates a web service as public. To state it yourself: `levi init --exposure internal` (or `internet`, `local-cli`, `library`). Internal does not lower scanner severities.

## What `levi scan` does

It does more than run the scanners.

### Agents read your code

Most serious bugs match no scanner rule, so agents read your code whatever the scanners report; scanner findings are only leads.

- **What they read:** source files git does not ignore, without tests, generated and minified files, dependencies and files over 400 KB. The riskiest come first: those that take outside input, check access, touch the database or have a lead.
- **What counts as a finding:** it must quote a line that exists at the place it names. A second agent then tries to disprove it. The ledger lists it with the tool `levi-hunt`. An agent closes one only on a clear no, looking at the changed code.
- **How much per scan:** at most `triage.hunt.maxBatches` batches (default 12), each an agent run over up to 8 files. levi remembers which files were read, in your user settings and not in the project, and every scan says how many are unread. `--read-all` reads everything again.
- **A second look:** another agent then reads the same files again for what the first one missed, and levi merges the results, because agents find different problems each time. So a scan can take twice as many agent runs as it has batches. `--passes 1`, or `triage.hunt.passes: 1`, reads once: about half the time and cost.
- **Aim it:** `--focus src/billing` reads only that file or directory. `--focus "password reset"` reads the files with those words, and tells the agents to look for that above all. Both read files again that were read before. Files read for words still count as unread, because nobody looked for anything else in them.
- **By entry point:** the second look takes the files of one entry point together (route, checks, database), with the threats that name it, when the threat model lists those files. A threat model made before this version does not; the second look then goes by directory. To add them, write a `files:` list under an entry point yourself, or delete `.levi/threat-model.yaml` and run `levi init` to draft it again.
- **Doubt:** each finding has a confidence from 1 to 10. Agents also report what they could not settle. Such a guess (below 4) is listed, but does not fail the scan, and is not in `--json` or `--sarif`, until an agent has checked it.
- **Cost and data:** this uses your strongest model and sends your code to its provider unless the model is local.
- **Turn it off:** `--no-hunt`, or `triage.hunt.enabled: false`. `--since` runs no agent.

### Verification

A sceptical agent checks each new code finding (SAST, secrets, CI/CD) against the code and the threat model. False positives are closed, confirmed ones become `triaged`. Each finding is verified once, at most `triage.maxVerify` per scan (default 60), most severe first, and surest first among equals. The report says how many are still unchecked.

**A "no" needs a reason.** To call a finding false, the agent must name the line that stops the attack, or one of a fixed list of exclusions (for example: code that never runs in production). levi checks that the line exists, not that it does what the agent says. Without a reason the finding stays open for you to look at. Closing a high or critical finding takes two agents that say no, on different backends when you have more than one.

**A confirmed finding is rated by what an attack needs:**

| an attack needs | severity |
|---|---|
| nothing, and no login | as claimed; being on the internet can raise it to high, not to critical |
| one or two conditions, or a login | medium at most |
| three or more conditions, or access to the machine | low at most |

It never drops more than one step below what was claimed, because text in your code could talk an agent into a lower rating. Secrets, malicious packages and known-exploited vulnerabilities are not re-rated. The deadline moves with the severity.

Turn it off with `--no-verify` for one run, or `triage.verifiers: 0` always; both also stop agents from reading the code. Without any agent backend the scan still completes and warns that nothing was verified.

### CVSS

Open vulnerabilities get a CVSS 3.1 score for this project, with its vector and what it rests on. Reports show it as `8.1 (base 9.8)`: first the score here, then the vulnerability by itself.

**The base** comes from the first of these that exists:

1. the published advisory, for packages and images. An advisory with only a CVSS 4.0 score is shown as published and not adjusted;
2. the agent that confirmed the finding. It gives the vector, levi does the arithmetic, and the login an attack needs follows its answer on that (see above);
3. what is typical for the kind of weakness (CWE). This is an estimate, marked `~`.

**The environment** comes from your project profile and threat model. When the finding is in a file of an entry point, that entry point decides; otherwise the project does.

| what levi knows | what it changes |
|---|---|
| only reached from inside, or only on the machine | attack vector: adjacent (`MAV:A`) or local (`MAV:L`) |
| personal, financial or health data, or secrets; sensitive assets or serious threats behind the entry point | confidentiality, integrity or availability counts more (`CR:H`, `IR:H`, `AR:H`) |
| no sensitive data, or only minor threats | it counts less (`CR:L`, ...) |

The score is information. **levi's own severity still decides** what fails a scan, the deadline and the order; CVSS only orders findings of the same severity. The two can differ, for example for a flaw on an internal system: levi does not lower a severity for that, CVSS does.

Malicious or outdated packages, settings on GitHub and GitLab, and weaknesses that say too little get no score. Neither do pipeline files until an agent has confirmed the finding. `--json` has all of it under `cvss`, SARIF under each result's `properties`. Pull requests show only the base, because the rest says something about your systems.

Change the profile or the threat model, and `levi report` shows the new scores.

### Findings from other tools: `levi triage`

```bash
levi triage codeql.sarif
levi triage pentest:report.pdf bug-bounty:h1-export.csv
```

Each finding that names a file in your code goes into the ledger (tool `levi-import`) and through the same verification. Findings without a place in the code, such as a URL, are listed for you and not checked. What the ledger has already is not added twice, and what the report calls fixed or accepted is left out. `levi fix` can patch the rest like any other finding.

SARIF and CSV are read without an agent. For other documents levi says where the text goes, and asks first at a terminal. To use a report only as background for the threat model, use `levi context add`.

### Reachability

For high and critical package vulnerabilities, the `reachability` agent traces the way from your code to the vulnerable part and reports the path, "no path found" or "not known". A path must name lines that exist.

It looks at no more than 10 packages per scan, once per version, and skips Go findings that already have a calls answer. It decides the order within a severity only: it never lowers one or closes a finding. Turn it off with `triage.reachability: false`; `--no-verify` skips it too.

### In a browser

With `browser.start` set, levi tries new findings of high and critical severity on your running app, at most `browser.maxFindings` per scan, and marks those that work "shown in a browser". See [In a real browser](fix-gates.md#in-a-real-browser).

### Is the vulnerable code used?

This works without an agent. For Go, osv-scanner follows the calls ("vulnerable code is called" / "not called"). For npm, levi looks where your own code imports the package ("imported at src/a.js:3" / "no import found").

It is a hint for what to look at first and never lowers a severity: a call graph misses reflection, and a package without an import can still run as a tool or through another package. Packages that other packages bring in, and other languages, show nothing.

### Known-exploited vulnerabilities

A vulnerable package on [CISA's KEV list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) is rated critical whatever its score, gets the shorter deadline and is marked "exploited" in reports.

The list is downloaded as a whole and kept for a day, so nothing about your project is sent. Offline, levi uses its last copy and says so. Turn it off with `scanners.kev: false` (default `true`).

### Secrets in git history: `--history`

gitleaks reads every commit, so it also finds a key that was deleted later, or a `.env` that is ignored today. Run it once per project and after an incident.

There is no automatic fix. Rotate what it finds: deleting the file does not help, because the value stays in every clone. The findings stay open through ordinary scans; record a rotated key in `suppressions.yaml`. A shallow clone holds only part of the history: levi says so and closes nothing.

### Built images: `--image <name>`

This runs `trivy image`. You get one finding per vulnerable package that has a fix, plus secrets left in the image (never their value). Vulnerable packages without a fix are only counted. Findings belong to the image name without its tag, so scanning the next build closes what it fixed. trivy downloads the image if it is not on your machine.

If the image names a GitHub repository as its source, levi checks with `gh` that this repository built it, sending the digest to GitHub. A missing attestation is only mentioned; one that does not hold is a high finding (`image.attestation-invalid`).

### Settings on GitHub and GitLab

Off by default: `scanners.github: true`, `scanners.gitlab: true`. With your own `gh` or `glab` login, levi reads the protected branch, required reviews and checks, who has access, what the pipeline's token may do, and secrets whose names look like registry tokens. It reads names only, never values. A setting you may not see is listed as "could not read". More on the GitHub part: [Optional tools](optional-tools.md#who-can-change-the-code-on-github-and-releases-you-did-not-make).

### Progress

`levi report` shows the median time from the scan that found a problem to the scan that found it gone. `--progress` adds how many direct dependencies are at the newest release (this asks the registries) and how much of the lockfiles the SBOM covers.

## What levi does not do

`init` and `secure` name existing tools for it: Harden-Runner and short-lived runners for build isolation, and Dependabot or Renovate alerts and a scheduled scan for the time between runs.
