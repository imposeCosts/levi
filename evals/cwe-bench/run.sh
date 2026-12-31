#!/bin/bash
# run.sh [smoke|validate|bench] [harbor options]: levi on CWE-bench v2 through Harbor. See README.md.
#   smoke      one small task of our own: checks the wiring, needs no access to the dataset
#   validate   no agent: the reference fix must score 1 on every task you select
#   bench      levi on the public set, e.g. ./run.sh bench -l 5
# BACKEND (e.g. claude-code) and MODEL choose the agent. Without them levi uses its own order.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); what=${1:-smoke}; [ $# -gt 0 ] && shift
venv=$here/../.cache/cwe-bench/venv; harbor=0.31.0
repo=https://huggingface.co/datasets/collinear-ai/cwe-bench; set=cwe-bench@2.0.1
if ! "$venv/bin/python" -c "import importlib.metadata as m; assert m.version('harbor') == '$harbor'" 2>/dev/null || ! "$venv/bin/harbor" --version >/dev/null 2>&1; then
  uv venv -q --clear --python 3.12 "$venv"
  uv pip install -q --python "$venv/bin/python" --exclude-newer 2026-12-22 "harbor==$harbor"
fi
export PYTHONPATH=$here
# Harbor fetches the tasks with git: let it use the login of `hf`, for huggingface.co only and without storing it anywhere.
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://huggingface.co.helper
export GIT_CONFIG_VALUE_0='!f() { [ "$1" = get ] || exit 0; echo username=hf; echo "password=${HF_TOKEN:-$(cat "${HF_HOME:-$HOME/.cache/huggingface}/token")}"; }; f'
agent=(--agent levi_agent:LeviAgent ${BACKEND:+--ak backend="$BACKEND"} ${MODEL:+--model "$MODEL"} ${MINUTES:+--ak minutes="$MINUTES"})
if [ -n "${MODEL:-}" ] && [ -z "${BACKEND:-}" ]; then echo "MODEL needs BACKEND" >&2; exit 2; fi
if [ "$what" = bench ] || { [ "$what" = validate ] && [ -z "${SMOKE:-}" ]; }; then
  if ! why=$(git ls-remote "$repo" HEAD 2>&1); then
    echo "no access to the tasks: $why" >&2
    echo "Accept the conditions on $repo with the account that \`hf auth whoami\` shows. A fine-grained token also needs read access to gated repositories." >&2
    exit 1
  fi
fi
common=(--env docker --yes -o "$here/../results/cwe-bench")
case $what in
  smoke) exec "$venv/bin/harbor" run -p "$here/smoke" "${agent[@]}" "${common[@]}" -n 1 "$@" ;;
  validate) from=(--repo "$repo" -d "$set"); [ -n "${SMOKE:-}" ] && from=(-p "$here/smoke")
    exec "$venv/bin/harbor" run "${from[@]}" --agent oracle "${common[@]}" -n 2 "$@" ;;
  bench) exec "$venv/bin/harbor" run --repo "$repo" -d "$set" "${agent[@]}" "${common[@]}" -n 2 "$@" ;;
  *) sed -n 2,6p "$0"; exit 2 ;;
esac
