# PatchEval: levi on 230 published CVEs

[PatchEval-Verified](https://github.com/bytedance/PatchEval) (ByteDance, Apache-2.0): 230 real vulnerabilities in Go (83), JavaScript (77) and Python (70).
Each has a Docker image with the vulnerable repository and a test that tries to exploit it. A case counts as fixed when that test passes with the patch.

```bash
pnpm eval:patcheval --validate              # no agent, no cost: do the cases hold on this machine?
pnpm eval:patcheval -b claude-code          # a fixed sample of 9, 3 per language
pnpm eval:patcheval --sample 30 -b claude-code -j 3
pnpm eval:patcheval CVE-2021-23376 -b claude-code --keep
pnpm eval:patcheval --all -b claude-code    # everything
pnpm eval:patcheval --resume evals/results/patcheval-<stamp>.json -b claude-code
```

Needs Docker. Images are about 0.6 GB to download and 2 GB or more unpacked. The run deletes each image it pulled once the case is graded, and pulls nothing more when less than 15 GB is free.

## What a case does

1. Copies the tracked files out of the image into a new repository with one commit. The exploit test, the original fix and any history stay in the image.
2. An agent reads the code and names the place the report is about. It gets the benchmark's description and nothing else: no CVE id, no weakness class, no location.
3. `levi fix` on that one finding, with levi's own checks and review.
4. The patch goes into a fresh container, and the benchmark's `fix-run.sh` decides.

Results are in `evals/results/patcheval-<stamp>.md` and `.json`; `-logs/` next to them has levi's output and the test's for each case.
`.patches.jsonl` is in the format of the benchmark's own `run_evaluation.py`, to check the grading independently.

`error` means that nothing was graded: no usage left, no login, a failed download. The report shows the score without and with those cases. Three errors in a row stop the run; `--resume` tries them again.

## Compared with the published table

- Published numbers are for all 230 cases. A sample of 9 or 30 has a wide interval, which the report prints.
- levi runs on this machine and not in the container, so its agents cannot run the project's tests. The benchmark's agents can. levi's test gate and its test-writer agent are off for the same reason.
- levi may not change dependency manifests, lockfiles, build scripts or CI. A case that needs such a change fails.
- Finding the place is part of this eval's code, not a levi command: `levi fix` needs a file. "Right file" in the report shows how often it was right.
- `--hint` skips that step and gives levi the vulnerable function. It measures only the fix and is not comparable.
- The CVEs are public, and a model may know the fixes.

The case list is pinned by commit and SHA-256 in `lib.ts`. Image tags can be changed by their owner, so the result records the digest.
