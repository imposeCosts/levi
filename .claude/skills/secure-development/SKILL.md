---
name: secure-development
description: Security rules for changing levi's code. Use when adding or editing anything in src/ that runs a command, reads or writes files, builds an agent prompt, defines an agent tool, adds a scanner or backend, calls the network, reads repository config, or touches dependencies; and when reviewing such a change.
---

# Secure development in levi

levi reads hostile repositories and hands their text to AI agents. Treat every file, file name, scanner result, package page and repository config as written by an attacker.

## Rules

1. **Commands.** Use `run()` from `src/util/exec.ts`: arguments as an array, no shell, a timeout, and an environment without credentials. Need a variable it strips? Name it in `keepEnv`, for that call only. A value that could start with `-` needs `--` before it, or a check.
2. **Paths.** Resolve any path from a repository, agent or config with `confine()` (reading) or `confineWrite()` (writing), and write with `writeFileNoFollow()` (`src/util/paths.ts`). A joined path alone does not stop `..` or symlinks.
3. **Ignored files.** `.gitignore` is a boundary: ignored files hold secrets. Go through `src/util/gitignore.ts`; never show an ignored file to an agent. A scanner that does not honour `.gitignore` gets the copy from `copyVisibleTree()`.
4. **Prompts.** Wrap outside text with `wrapUntrusted()` and cap it with `clip()` (`src/util/untrusted.ts`). Never build instructions from it.
5. **Agent tools** (`src/tools/registry.ts`). Give a tool only to the roles that need it, with a strict zod schema. Only the fix role edits code and only the test role writes test files. No tool may run a command the agent chose.
6. **Verdicts.** Code decides, agents advise. An agent may make a result stricter, never turn a block into an allow.
7. **Fail closed.** A check that could not run is not a pass: report it as skipped, held or failed. An unreadable lockfile does not mean "no changes".
8. **Repository config is untrusted.** A setting that runs commands, reads outside the repository or sends data elsewhere belongs in the sinks list in `src/config/user.ts`, so the user has to approve it.
9. **Secrets.** Never put them in logs, findings, fingerprints, reports or fixtures. Secret findings carry no snippet.
10. **Network.** Send package names and ids, never code or paths. Set a timeout; optional services must not block or fail a command when they are down.
11. **Dependencies.** Prefer none. A new one must be older than the cooldown in `pnpm-workspace.yaml`; read its install script before adding it to `allowBuilds`. Pin downloads by checksum or commit.

## Before calling it done

- Add a test for the attack as well as the normal case: `..`, a symlink, a leading `-`, a forged closing tag, a tool that is missing or returns rubbish. `test/security-fixes.test.ts` has examples.
- Tests must not depend on tools, skills or config installed on this machine.
- Run `pnpm run check` (lint, types, tests, build). The installed `levi` runs `dist/`, so an unbuilt change is not live.
- If a security property changed, update "Security design" in `README.md`.
- Say plainly what was not tested against the real tool or service.
