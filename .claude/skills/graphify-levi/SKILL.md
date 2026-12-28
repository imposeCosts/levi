---
name: graphify-levi
description: Answer questions about how levi's code fits together from its graphify knowledge graph. Use for "where is", "what calls", "what breaks if I change" and "how does X reach Y" questions in this repository, before a broad search, and to refresh the graph after code changes. For building graphs of anything else, use the general graphify skill.
---

# The graphify graph of levi

The graph is in `graphify-out/` (git-ignored, so each clone builds its own). Run from the repository root:

| Question | Command |
|---|---|
| What is this function connected to? | `graphify explain "fixFindings()"` |
| What is affected if I change it? | `graphify affected "confine()"` |
| How does one thing reach another? | `graphify path "scanRepo()" "parseSarif()"` |
| Broad question | `graphify query "how does levi fix verify a patch"` |

Functions are named with `()`, files by name (`fix.ts`). Exit code 3 means the name is ambiguous (candidates are listed), 4 means no match. `query` says when it cut its answer: raise `--budget`, or ask something narrower.

## Keep it current

- Refresh after code changes, or when a name you know exists is not found: `graphify update .` (code only, no LLM, no cost).
- `update` does not re-read the meaning of Markdown docs. That, and a first build when `graphify-out/graph.json` is missing, needs the general `/graphify` skill, which uses an LLM: ask the user first.
- After deleting a lot of code, `update` may refuse a smaller graph; `--force` accepts it.

## Limits

The graph says where to look, not what is true. Open the file before relying on an answer or editing. Links marked `INFERRED` or `AMBIGUOUS` are guesses, and calls made through tables or callbacks (agent tools, scanner tasks) can be missing: confirm "nothing uses this" with a text search.
