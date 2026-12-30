#!/bin/bash
# Prepares evals/.cache/dvwa: one copy of DVWA per tool, the same files in both. Uses the 0security
# binaries that evals/nextjs/setup.sh downloads. Help pages, docs and tests are removed: they explain the bugs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=$here/../.cache/dvwa; commit=5c41a21910ff71d9aabfa356193c2fb9af035661
mkdir -p "$w"/{tmp,res,homes}; cd "$w"
[ -d src ] || git clone -q https://github.com/c-goosen/DVWA-test.git src
[ "$(git -C src rev-parse HEAD)" = "$commit" ] || git -C src checkout -q "$commit"
rm -rf base; mkdir base; git -C src archive HEAD | tar x -C base; cd base
rm -rf vulnerabilities/*/help README*.md CHANGELOG.md SECURITY.md docs tests external .github vulnerabilities/*/README.md dvwa/includes/Parsedown.php
printf '# DVWA\n\nA PHP web application. It answers HTTP requests.\n' > README.md
git init -q -b main; git add -A; git -c user.name=eval -c user.email=eval@levi.invalid commit -qm "the application"
cd ..; rm -rf levi-build; mkdir levi-build; cp -r "$here"/../../{dist,rules,data,package.json,VERSION} levi-build/; ln -s "$(cd "$here/../.." && pwd)/node_modules" levi-build/node_modules
echo "$(git -C base ls-files '*.php' '*.js' | wc -l) PHP and JavaScript files, levi $(cat levi-build/VERSION)"
