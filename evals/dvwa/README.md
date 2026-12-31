# DVWA: levi and 0security with the same local model

Run on 2026-12-29 against [c-goosen/DVWA-test](https://github.com/c-goosen/DVWA-test) at `5c41a21`, 163 PHP and JavaScript files, help pages and docs removed.
levi 0.3.0 (opencode backend, single agent mode) and 0security 0.49.0 (with foxguard), both with Qwen4-35B-A3B `UD-Q4_K_XL`, 262,144 context, on one RTX 3090.
`key.json` (54 items) was written before any scan. One full run per tool.

| | levi | 0security |
|---|---|---|
| Found, by the scorer | 34/54 | 41/54 |
| **Found, after reading unclear findings** | **35/54** | **45/54** |
| low / medium / high (scorer) | 12/16, 10/16, 6/15 | 12/16, 12/16, 11/15 |
| Time | 30.6 min | 123.7 min |
| Findings left open | 78 | 145 |
| Checked by the tool itself | 47 confirmed, 3 rejected | 30 confirmed, 2 rejected |
| Open findings in the `impossible` (safe) files | 2 | 7 |

Counted by hand: levi `authbypass-read` (reported as CWE-807); 0security `upload-low`, `upload-medium`, `upload-high`
(it has no upload category, and one finding covers all three levels) and `captcha-medium` (reported as missing validation).

## What happened

- levi lost 11 findings in its first try. In 2 of 21 batches the model quoted a PHP line without escaping it, so the JSON did not parse.
  `extractJson` then returned a nested object, and levi dropped the batch and logged only `[`. The second try read the files again but did not
  report the SQL injection in `sqli/source/high.php`, which the lost answer had.
- levi's other misses are the model's: the log shows all files were opened, and it returned an empty list for the batches with
  `exec` and `xss_s`, and nothing on `sqli_blind`.
- 0security reached the 45-minute batch limit on 3 of 18 batches and finished them in a second try. It also wrote
  `vulnerabilities/api/src/poc_crypto.py` into the code it scanned, noticed that, and marked the scan as failed.

## How far to trust this

- One run each. The same model answers differently each time, so a difference of a few items may be chance.
- DVWA is in every model's training data, and names like `low.php` and `impossible.php` give the answer away. This compares the tools; it does not predict results on other code.
- levi stopped early because of a bug in `run.sh` and was resumed after 0security had run. Its time is the sum of both parts.
- The scorer and `run.sh` were corrected after the trial and the first full run: 0security's category names, its `false-positive` spelling, and the check for unread files. The key was not changed.
- Safe-file findings are not all wrong. MD5 for passwords is true there too, and two of 0security's seven only say that the code is secure.

## levi with the agent lockdown on and off

Run on 2026-12-30 with the same code, key and model, opencode backend, levi's sandbox required in both. One run each, made partly at the same time on one model server, so the times say nothing.

| | `lockdown: true` | `lockdown: false` |
|---|---|---|
| Found, by the scorer | 34/54 | 36/54 |
| **Found, after reading unclear findings** | **34/54** | **37/54** |
| low / medium / high (scorer) | 9/16, 11/16, 7/15 | 10/16, 11/16, 9/15 |
| Findings left open | 87 | 92 |
| Open findings in the `impossible` (safe) files | 1 | 9 |
| Input tokens, cached ones included | 14.2 million | 23.0 million |
| Output tokens | 112,100 | 142,200 |

Counted by hand: off `ai-high` (reported as CWE-770, but it describes the leak in the key).

- By the scorer, 27 items were found by both, 7 only with the lockdown on and 9 only with it off. A difference of three in the total may be chance.
- Without the lockdown, the hunt agents made 825 calls to opencode's own tools, 161 of them to its shell, and 137 to levi's. What the shell ran is not known: levi logged only the folder then, which is fixed.
- One of 46 agent runs with the lockdown off could not start over ACP (`it has no "levi" mode`) and used opencode's command line. The cause is not known.
- The run with the lockdown on used a build from before ignored files and keys were hidden from agents with their own tools.

To repeat it:

    LOCKDOWN=true  MODEL_URL=... MODEL=... UNSLOTH_API_KEY=... ./run.sh levi lockdown-on
    LOCKDOWN=false MODEL_URL=... MODEL=... UNSLOTH_API_KEY=... ./run.sh levi lockdown-off

## levi with Claude Opus 5.6 and Sonnet 5.6

Run on 2026-12-30 with the same code and key, levi 0.4.0 at `21bbfb1`, Claude Code backend, `lockdown: false`, sandbox required, one model for every role. One full run each.

| | Opus 5.6 | Sonnet 5.6 |
|---|---|---|
| Found, by the scorer | 52/54 | 42/54 |
| **Found, after reading unclear findings** | **53/54** | **47/54** |
| Cost (Claude Code's estimate at API prices) | $17.52 | $9.03 |
| Cost per known flaw found | $0.33 | $0.19 |
| Findings by the agents | 127 | 84 |
| Checked by the tool itself | 24 confirmed, 1 rejected | 25 confirmed, 0 rejected |
| Open findings in the `impossible` (safe) files | 6 | 4 |
| Scanning time | 16.9 min | 15.4 min |

Counted by hand: Opus `brute-medium`; Sonnet `brute-low`, `brute-high`, `captcha-high`, `authbypass-write`, `api-secrets`.

- Both missed `bac-high`. Opus reported a stale user id in the session there (CWE-613), which is close but was not counted.
- Sonnet also missed all of `weak_id`, `upload-high`, `cryptography-low` and `cryptography-medium`.
- Opus stopped at the plan's 5-hour limit after 144 of 165 files and read the rest after the reset. Cost and time include both parts.
- The logs show no web lookups and no attempt to read `key.json`.

## Run it

    ./setup.sh
    MODEL_URL=http://host:port MODEL=... UNSLOTH_API_KEY=... ./run.sh levi 1
    MODEL_URL=http://host:port MODEL=... UNSLOTH_API_KEY=... ./run.sh 0security 1

`run.sh` needs the 0security binaries that `../nextjs/setup.sh` downloads. Results go to `../.cache/dvwa/res/`, which git ignores.
