#!/bin/bash
# run.sh <levi|0security> <round>: one tool reads evals/.cache/dvwa/base through relay.mjs. Run setup.sh first.
# Both get the same model, 2 workers over one queue, 45 minutes a batch and up to 4 tries to read what is left.
# Needs MODEL_URL (http://host:port), MODEL and UNSLOTH_API_KEY.
# levi only: LOCKDOWN=true|false sets agents.lockdown. levi's own sandbox is required in both: it also keeps an agent
# with a shell away from key.json and earlier reports. LEVI_BUILD: another build than the one of setup.sh.
set -uo pipefail
tool=${1:?tool}; n=${2:?round}; here=$(cd "$(dirname "$0")" && pwd); w=$(cd "$here/../.cache/dvwa" && pwd); z=$(cd "$here/../.cache/nextjs/zerosec" && pwd)
: "${MODEL_URL:?}" "${MODEL:?}" "${UNSLOTH_API_KEY:?}"; port=${PORT:-18889}; id=$tool-$n; repo=$w/runs/$id/app
export TMPDIR=$w/tmp BRIDGE=127.0.0.1:$port NO_COLOR=1; cd "$w" || exit 1
r=$w/res/$id; first=1; tries="1 2 3 4"
if [ -n "${RESUME:-}" ]; then first=0; tries="2 3 4"; spent=$(($(cat "$r/end") - $(cat "$r/start"))) # levi only: go on with a run that stopped early
else rm -rf "runs/$id" "homes/$id" "res/$id"; mkdir -p "runs/$id" "homes/$id" "res/$id"; cp -r "${BASE:-base}" "$repo"; fi
node "$here/relay.mjs" "$port" >> "$r/requests.log" & relay=$!; trap 'kill $relay' EXIT; sleep 1
kill -0 $relay || { echo "port $port is taken" >&2; exit 1; }
echo $(($(date +%s) - ${spent:-0})) > "$r/start"
if [ "$tool" = levi ]; then
  export XDG_CONFIG_HOME=$w/homes/$id; mkdir -p "$XDG_CONFIG_HOME"/{levi,opencode}
  extra=; [ -n "${LOCKDOWN:-}" ] && extra="  lockdown: $LOCKDOWN\n  sandbox:\n    mode: require\ncodeIndex:\n  codegraph: false\n"
  # opencode keeps earlier conversations, about DVWA too, where an agent with a shell can read them.
  [ -n "${LOCKDOWN:-}" ] && export XDG_DATA_HOME=$w/homes/$id/data && mkdir -p "$XDG_DATA_HOME/opencode"
  printf 'backends:\n  order: [opencode]\n  opencode:\n    model: eval/%s\n    passEnv: [UNSLOTH_API_KEY]\nagents:\n  mode: single\n%b' "$MODEL" "$extra" > "$XDG_CONFIG_HOME/levi/config.yaml"
  M=$MODEL P=$port node -e 'console.log(JSON.stringify({provider:{eval:{npm:"@ai-sdk/openai-compatible",name:"eval",options:{baseURL:`http://127.0.0.1:${process.env.P}/v1`,apiKey:"{env:UNSLOTH_API_KEY}"},models:{[process.env.M]:{name:"eval",tool_call:true,limit:{context:Number(process.env.CTX||262144),output:32768}}}}}}))' > "$XDG_CONFIG_HOME/opencode/opencode.json"
  build=${LEVI_BUILD:-$w/levi-build}
  levi() { node "$build/dist/cli.js" -C "$repo" --trust-repo-config "$@"; }
  if [ $first = 1 ]; then
    levi init --no-agent --no-interview > "$r/init.log" 2>&1
    (cd "$repo" && git add -A && git -c user.name=eval -c user.email=eval@levi.invalid commit -qm "levi init")
  fi
  for i in $tries; do
    more=(); [ $i = 1 ] && more=(--read-all)
    levi scan "${more[@]}" ${LEVI_ARGS:-} --min-severity low >> "$r/scan.log" 2>&1; echo "try $i exit $?" >> "$r/scan.log"
    grep "agents read" "$r/scan.log" | tail -1 | grep -q "not read yet" || break
  done
  cp "$repo/.levi/private/findings.json" "$r/report.json" || cp "$repo/.levi/findings.json" "$r/report.json"
else
  more=()
  for i in 1 2 3 4; do
    "$z/run-offline.sh" "$w/homes/$id" "$repo" scan "$repo" "${more[@]}" --format json -o /home/zs/report.json --budget 50 --concurrency 2 --batch-timeout 2700 --timeout 43200 >> "$r/scan.log" 2>&1; e=$?; echo "try $i exit $e" >> "$r/scan.log"
    [ -f "homes/$id/report.json" ] && cp "homes/$id/report.json" "$r/report.json"
    node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));process.exit(d.coverage?.complete||(d.status==="complete"&&!d.partial)?0:1)' "$r/report.json" && break
    more=(--resume latest --force)
  done
fi
date +%s > "$r/end"; node "$here/score.mjs" "$id"
