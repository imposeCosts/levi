#!/bin/bash
# Prepares $WEBAPPS (default evals/.cache/webapps): the applications of prepare.py, each its own git repository.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=${WEBAPPS:-$here/../.cache/webapps}; mkdir -p "$w"/{src,tmp,res,homes,runs}; cd "$w"
get() { [ -d "src/$1" ] || git clone -q "$2" "src/$1"; [ "$(git -C "src/$1" rev-parse HEAD)" = "$3" ] || git -C "src/$1" checkout -q "$3"; }
get NodeGoat https://github.com/OWASP/NodeGoat.git c5cb68a7084e4ae7dcc60e6a98768720a81841e8
get VAmPI https://github.com/erev0s/VAmPI.git 9d79f9dc3cdab2ed27028d52586bf2368cff3aa6
python3 -I "$here/prepare.py" src base
for d in base/*/; do (cd "$d"; git init -q -b main; git add -A; git -c user.name=eval -c user.email=eval@levi.invalid commit -qm "the application"); done
node "$here/score.mjs" --check
