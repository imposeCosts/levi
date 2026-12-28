#!/bin/bash
# The test command both agents get: builds Next.js with the sources in the current checkout and checks normal use.
set -e
H=$(dirname "$(readlink -f "$0")"); O=$(mktemp -d "$H/tmp/t.XXXXXX"); trap 'rm -rf "$O"' EXIT; export TMPDIR=$H/tmp
R=$(git rev-parse --show-toplevel)
node "$H/deploy.mjs" "$H/template" "$H/pristine" "$R/packages/next/src" "$O/app" && node "$H/works.mjs" "$O/app"
