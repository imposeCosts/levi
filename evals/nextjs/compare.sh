#!/bin/bash
# compare.sh <round>: both tools look for bugs in the same sources with the same model, one tool after
# the other and one request at a time (one-at-a-time.mjs). Run setup.sh first. Needs:
#   MODEL_URL (http://host:port), MODEL, UNSLOTH_API_KEY, and XDG_CONFIG_HOME with levi's and opencode's
#   settings for that model, where opencode's address is http://127.0.0.1:18888/v1
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=$(cd "$here/../.cache/nextjs" && pwd); n=${1:?round}; cd "$w" || exit 1
: "${MODEL_URL:?}" "${MODEL:?}" "${UNSLOTH_API_KEY:?}" "${XDG_CONFIG_HOME:?}"; export TMPDIR=$w/tmp BRIDGE=127.0.0.1:18888
node "$here/one-at-a-time.mjs" 18888 > "res/requests-$n.log" & relay=$!; trap 'kill $relay' EXIT

levi() { rm -rf "$XDG_CONFIG_HOME/levi/read"; node "$here/detect.mjs" levi "$n" > /dev/null; }
zero() {
  rm -rf "scan-0sec-$n" "homes/scan-$n" "res/0sec-$n"*; cp -r scan-0sec "scan-0sec-$n"; mkdir -p "homes/scan-$n"; date +%s > "res/0sec-$n.start"
  more=()
  for i in "" -r1 -r2 -r3; do
    zerosec/run-offline.sh "$w/homes/scan-$n" "$w/scan-0sec-$n" scan "$w/scan-0sec-$n" "${more[@]}" --format json -o "/home/zs/report$i.json" --budget 50 --concurrency 1 --batch-timeout 2400 --timeout 14400 > "res/0sec-$n$i.log" 2>&1; e=$?
    cp "homes/scan-$n/report$i.json" "res/0sec-$n$i.json"; more=(--resume latest --force)
    [ $e = 0 ] && break; grep -q "not reviewed\|partial" "res/0sec-$n$i.log" || break
  done
  date +%s > "res/0sec-$n.end"; node "$here/detect.mjs" 0security "$n" > /dev/null
}
levi; zero
echo "results: $w/res/detect-levi-$n.json $w/res/detect-0security-$n.json"
