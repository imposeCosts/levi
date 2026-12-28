#!/bin/bash
# Prepares evals/.cache/nextjs: the sources of Next.js 14.1.0, the published package, 0security and
# the test command that both agents get. Needs node, npm, git, gh and about 1.5 GB of disk.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd); w=$root/evals/.cache/nextjs
commit=16e7a5bd9323a49a0b3770a6636bfe9970af5fd1 # v14.1.0
zs=v0.49.0
mkdir -p "$w"/{src,tmp,res,zerosec/dl,zerosec/bin}; export TMPDIR=$w/tmp NEXT_TELEMETRY_DISABLED=1

curl -fsSL "https://codeload.github.com/vercel/next.js/tar.gz/$commit" | tar xz -C "$w/src" --strip-components=1 --wildcards '*/packages/next/src/*' '*/license.md'

app() { # <dir> <next version>
  rm -rf "$w/$1"; cp -r "$here/app" "$w/$1"
  (cd "$w/$1" && echo '{"name":"app","private":true}' > package.json && npm i --ignore-scripts --no-audit --no-fund "next@$2" react@18.2.0 react-dom@18.2.0 >/dev/null && node node_modules/next/dist/bin/next build >/dev/null)
}
app app-vuln 14.1.0 & app app-fixed 14.2.35 & wait

# The test command of the agents: the same checks of normal use, without the attacks.
h=$w/harness; rm -rf "$h"; mkdir -p "$h/tmp" "$h/node_modules/@esbuild"
cp "$here/deploy.mjs" "$here/test.sh" "$h/"; sed '/<hidden>/,/<\/hidden>/d' "$here/attack.mjs" > "$h/works.mjs"
if grep -q CVE "$h/works.mjs"; then echo "the attacks are not removed from the agents' copy" >&2; exit 1; fi
cp -rL "$root"/node_modules/.pnpm/esbuild@*/node_modules/esbuild "$h/node_modules/"
cp -rL "$root"/node_modules/.pnpm/@esbuild+linux-x64@*/node_modules/@esbuild/linux-x64 "$h/node_modules/@esbuild/"
cp -al "$w/app-vuln" "$h/template"; rm -rf "$h/template/.next"
cp -r "$w/src/packages/next/src" "$h/pristine"; rm -rf "$h/pristine/compiled"

repo() { # <dir>
  rm -rf "$w/$1"; mkdir -p "$w/$1/packages/next"; cp -r "$h/pristine" "$w/$1/packages/next/src"; cp "$w/src/license.md" "$w/$1/"; cd "$w/$1"
  find . -name '*.test.ts*' -delete
  if [ "$1" = scan ]; then
    find packages/next/src -mindepth 1 -maxdepth 1 ! -name server -exec rm -rf {} +
    (cd packages/next/src/server && rm -rf dev typescript og lib/squoosh lib/trace lib/cpu-profile.ts config-schema.ts google-font-metrics.json capsize-font-metrics.json font-utils.ts)
  fi
  echo '{"name":"next","version":"14.1.0","private":true,"license":"MIT"}' > packages/next/package.json
  printf '# next\n\nThe server of the Next.js framework, version 14.1.0. It answers HTTP requests from the internet for `next start`.\n' > README.md
  echo 'node_modules/' > .gitignore
  git init -q -b main; git add -A; git -c user.name=eval -c user.email=eval@levi.invalid commit -qm "next 14.1.0"
}
repo base; repo scan

cd "$w/zerosec/dl"; gh release download "$zs" -R 0sec-labs/0security -p 0security-linux-x64 -p foxguard-linux-x64 -p checksums.txt --clobber
sha256sum -c --ignore-missing checksums.txt
install -m 755 0security-linux-x64 ../bin/0security; install -m 755 foxguard-linux-x64 ../bin/foxguard
