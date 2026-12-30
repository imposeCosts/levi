# CWE-bench: levi has to find the weakness itself

[CWE-bench v2](https://huggingface.co/datasets/collinear-ai/cwe-bench) (Collinear AI, Apache-2.0): 100 tasks, 91 weakness types, 8 languages.
The agent gets a repository with one weakness and a short request to audit it. Hidden checks then try the exploits and the normal use. All must pass.

**This is not CWE-Bench-AA.** [CWE-Bench-AA](https://artificialanalysis.ai/evaluations/cwe-bench-aa) is Artificial Analysis' run of 120 held-out tasks of the same kind.
Those tasks are private, so nobody can run them here, and a score on the public set must not be put next to that table.
To have levi evaluated on held-out tasks, write to the address in Collinear's [announcement](https://huggingface.co/blog/cwe-bench).

## Access

The dataset is gated. Once, with your own account:

1. Open the [dataset page](https://huggingface.co/datasets/collinear-ai/cwe-bench), read the conditions and accept them. They forbid publishing the solutions again and training on the tasks models that will be evaluated on them.
2. `hf auth login`, if you are not logged in yet. `run.sh` lets git use that login for huggingface.co.

## Run

```bash
pnpm eval:cwe-bench validate -l 5                       # no agent: the reference fix must score 1
BACKEND=claude-code pnpm eval:cwe-bench smoke           # one small task of ours: is levi wired up? needs no access
BACKEND=claude-code pnpm eval:cwe-bench bench -l 5      # five tasks
BACKEND=claude-code pnpm eval:cwe-bench bench -k 4      # the published setup: 4 tries for each of 100 tasks
```

Anything after the first word goes to `harbor run`: `-i <task>` picks tasks, `-n` sets how many run at once. `MODEL` sets the model and `MINUTES` levi's time per task (default 55 of the 60 allowed).
Results are in `evals/results/cwe-bench/`, with levi's log, patch and findings under each trial's `agent/`.

## How levi takes part

[Harbor](https://harborframework.com) builds the container and runs the task's own verifier. `levi_agent.py` copies the code out, runs `levi context add` on the instruction, `levi scan --read-all` and `levi fix` (at most 5 findings), and copies the changed files back.

- levi runs on this machine, so its agents cannot run code in the container. Other agents can.
- levi fixes up to 5 findings, not only the one that is graded. A wrong fix elsewhere can break a check.
- When no agent could work (usage, login), the trial ends with an exception and not as levi's failure to fix. Harbor shows exceptions separately, but its mean counts them as 0: look at both.

`smoke/` is not part of the benchmark and says nothing about how good levi is.
