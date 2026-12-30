#!/bin/bash
# run.sh <app> <setup> <round>: levi reads one application of setup.sh. app: retire, books, books-ok.
#   setup: base = levi before the change ($WEBAPPS/build-base); check = with the missing-protections check, one pass;
#          check2 = the same with a second pass (both $WEBAPPS/build-new)
# run.sh all [rounds]: every application and setup, mixed, so that a slow hour hits all setups alike. Finished runs are kept.
# Needs MODEL_URL, MODEL and UNSLOTH_API_KEY, like ../dvwa/run.sh. No Tariff, so that the prompt is the only difference.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); export WEBAPPS=${WEBAPPS:-$here/../.cache/webapps}; w=$(cd "$WEBAPPS" && pwd)
if [ "${1:-}" = all ]; then
  for n in $(seq "${2:-3}"); do for app in books books-ok retire; do
    s=(base check check2); for i in 0 1 2; do x=${s[$(((i + n) % 3))]}; [ -f "$w/res/$app.$x.$n/end" ] || "$0" "$app" "$x" "$n"; done
  done; done
  exec node "$here/score.mjs"
fi
app=${1:?app}; setup=${2:?setup}; n=${3:?round}; id=$app.$setup.$n; port=${PORT:-18893}
: "${MODEL_URL:?}" "${MODEL:?}" "${UNSLOTH_API_KEY:?}"
build=$w/build-new; more=(); case $setup in base) build=$w/build-base ;; check) more=(--passes 1) ;; check2) more=(--passes 2) ;; *) echo "no setup $setup" >&2; exit 1 ;; esac
rm -rf "$w"/{runs,homes,res}/"$id"; mkdir -p "$w"/{runs,homes,res}/"$id"; r=$w/res/$id; repo=$w/runs/$id/app; cp -r "$w/base/$app" "$repo"
export TMPDIR=$w/tmp NO_COLOR=1 XDG_CONFIG_HOME=$w/homes/$id; unset LEVI_TARIFF_URL; cd "$w" || exit 1
node "$here/../dvwa/relay.mjs" "$port" >> "$r/requests.log" & relay=$!; trap 'kill $relay' EXIT; sleep 1
kill -0 $relay || { echo "port $port is taken" >&2; exit 1; }
mkdir -p "$XDG_CONFIG_HOME"/{levi,opencode}
printf 'backends:\n  order: [opencode]\n  opencode:\n    model: eval/%s\n    passEnv: [UNSLOTH_API_KEY]\nagents:\n  mode: single\n' "$MODEL" > "$XDG_CONFIG_HOME/levi/config.yaml"
M=$MODEL P=$port node -e 'console.log(JSON.stringify({provider:{eval:{npm:"@ai-sdk/openai-compatible",name:"eval",options:{baseURL:`http://127.0.0.1:${process.env.P}/v1`,apiKey:"{env:UNSLOTH_API_KEY}"},models:{[process.env.M]:{name:"eval",tool_call:true,limit:{context:262144,output:32768}}}}}}))' > "$XDG_CONFIG_HOME/opencode/opencode.json"
levi() { node "$build/dist/cli.js" -C "$repo" --trust-repo-config "$@"; }
date +%s > "$r/start"
levi init --no-agent --no-interview > "$r/init.log" 2>&1
(cd "$repo" && git add -A && git -c user.name=eval -c user.email=eval@levi.invalid commit -qm "levi init")
for i in 1 2 3; do
  all=(); [ $i = 1 ] && all=(--read-all)
  levi scan "${all[@]}" "${more[@]}" --min-severity low >> "$r/scan.log" 2>&1; echo "try $i exit $?" >> "$r/scan.log"
  grep "agents read" "$r/scan.log" | tail -1 | grep -q "not read yet" || break
done
cp "$repo/.levi/private/findings.json" "$r/report.json" 2> /dev/null || cp "$repo/.levi/findings.json" "$r/report.json" || exit 1
date +%s > "$r/end"; echo "$id done"
