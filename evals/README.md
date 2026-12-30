# evals/

The eval suite: real CVEs in widely used libraries, at least one per language, fixed by levi and graded against
the upstream fix. **Documentation: [EVALS.md](../EVALS.md)**: running, a local-model example, the cases,
grading, results, adding a case.

```bash
pnpm eval:validate              # the cases hold (no agent)
pnpm eval --detect-only         # did the scanners find them (no agent)
pnpm eval -b claude-code        # scan → fix → grade
```

| path | |
|---|---|
| `run.ts` | the runner (`pnpm eval`, `node evals/run.ts --help`) |
| `lib/cases.ts` | `case.yaml` schema and loading |
| `lib/fetch.ts` | pinned downloads, `sources.lock.json` checks, `upstream.patch` filtering |
| `lib/toolchain.ts` | local toolchain or Docker (`--network none`) |
| `lib/grade.ts` | comparing a patch with the upstream fix by location |
| `cases/<id>/` | `case.yaml`, `upstream.patch`, `visible/` (regression test, build files), `hidden/` (exploit test) |
| `agents/` | test sets and runner for the supply-chain agents (`pnpm eval:agents`) |
| `lib/solve.ts` | levi on one checkout of an outside benchmark, as its own process |
| `patcheval/` | [PatchEval-Verified](patcheval/README.md): 230 CVEs (`pnpm eval:patcheval`) |
| `cwe-bench/` | [CWE-bench v2](cwe-bench/README.md) through Harbor (`pnpm eval:cwe-bench`) |
| `decisions/` | what the optional decision model knows about vulnerable code and fixes (`pnpm eval:decisions`) |
| `sources.lock.json` | SHA-256 of every upstream file the cases use |
| `.cache/`, `results/` | downloads and run reports (git-ignored) |
