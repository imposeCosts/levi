# Two web applications that are not DVWA

Does a change to how agents read code find more, on code it was not written for? `run.sh all` compares three setups of levi with the same model, three rounds each:

- `base`: levi at `3c1205e`
- `check`: with the missing-protections step in the hunt prompt, and `--passes 1`
- `check2`: the same, with `--passes 2` (the default)

The code is [NodeGoat](https://github.com/OWASP/NodeGoat) (`retire`, 20 known bugs) and [VAmPI](https://github.com/erev0s/VAmPI) (`books`, 13), without comments, tutorials and names that give the bugs away (`prepare.py`).
VAmPI has a switch that repairs five of its bugs; `books-ok` is that version, where reporting one of the five is a false alarm.
`key.mjs` was written before any scan.

    ./setup.sh
    MODEL_URL=http://host:port MODEL=name UNSLOTH_API_KEY=... ./run.sh all 3
    ./score.mjs                  # all runs
    ./score.mjs retire.base.1    # one run: what it missed, and findings outside the key to read by hand

Both applications are public, so a model may know them from training. That affects all setups alike.
