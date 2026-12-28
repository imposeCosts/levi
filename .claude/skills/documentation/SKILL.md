---
name: documentation
description: How levi's documentation is organised, written and exported to PDF. Use when a change adds or alters a command, option, config key, scanner, backend or security property; when writing or editing README.md, EVALS.md, TODO.md, evals/README.md or anything in docs/; and when asked for PDFs of the docs.
---

# Documentation in levi

## Where things go

| File | Holds |
|---|---|
| `README.md` | What users need: install, commands, config, security design, limitations |
| `EVALS.md`, `evals/README.md` | How the evals work and their results; how to run and add cases |
| `TODO.md` | Planned work |
| `CHANGES.md`, `VERSION` | What changed per version, for users; the current version (also in `package.json`) |
| `docs/*.md` | Research and longer reports |
| `docs/*.pdf` | Generated from the Markdown. Never edit by hand |

## When code changes

- New or changed command or option: its description in `src/cli.ts` and its README section. Check with `node dist/cli.js <command> --help` after a build.
- New or changed config key: the comment in `src/config/schema.ts` and the README, with the default.
- Changed security property: "Security design" in the README. New known gap: "Limitations".
- Anything a user would notice: a line in the newest `CHANGES.md` entry.
- Work finished from `TODO.md` or a report in `docs/`: update that text, so it does not describe a gap that is closed.

## Writing

- Check every claim against the code, and run every command you document. Mark what was not tested.
- Lead with what the reader can do. Short sentences, plain words, no marketing.
- Say what is off by default, what is sent over the network, and what a feature does not do.
- For outside facts, link the source; for reports, give the research date and separate vendor claims from what was checked.
- Never include secrets, personal paths, or names of private projects.

## PDFs

```bash
bash .claude/skills/documentation/scripts/build-pdfs.sh          # all of them, into docs/
bash .claude/skills/documentation/scripts/build-pdfs.sh TODO.md  # only some
```

It needs LibreOffice and python3, and works offline. Rebuild after editing a source file, then look at the pages you changed: long code lines and diagrams are what breaks.
