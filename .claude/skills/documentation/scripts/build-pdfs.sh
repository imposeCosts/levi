#!/usr/bin/env bash
# Export levi's Markdown docs to docs/*.pdf with LibreOffice. Usage: build-pdfs.sh [file.md ...]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../.."

if [ $# -eq 0 ]; then set -- README.md EVALS.md TODO.md evals/README.md docs/*.md; fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
office() { libreoffice --headless "-env:UserInstallation=file://$tmp/profile" "$@" >/dev/null 2>&1; }

for src in "$@"; do
  case $src in
    docs/*) name=$(basename "$src" .md) ;;
    *) name=${src%.md}; name=${name//\//-} ;; # evals/README.md -> evals-README
  esac
  # LibreOffice drops the titles of collapsed sections: make them plain bold text.
  sed -E 's#<summary>(.*)</summary>#**\1**#; s#</?details>##' "$src" > "$tmp/$name.md"
  office --convert-to fodt --outdir "$tmp" "$tmp/$name.md"
  # A smaller code font, so diagrams and long commands do not wrap.
  python3 -I - "$tmp/$name.fodt" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
size = 'fo:font-size="7pt" style:font-size-asian="7pt" style:font-size-complex="7pt"'
def shrink(m):
    s = m.group(0)
    if s.endswith("/>"):
        s = s[:-2] + "></style:style>"
    s = re.sub(r' (fo:font-size|style:font-size-asian|style:font-size-complex)="[^"]*"', "", s)
    if "<style:text-properties" in s:
        return s.replace("<style:text-properties", f"<style:text-properties {size}", 1)
    return s.replace("</style:style>", f"<style:text-properties {size}/></style:style>")
text = re.sub(r'<style:style style:name="Preformatted_20_Text"(?:[^>]*/>|.*?</style:style>)', shrink, text, flags=re.S)
open(path, "w", encoding="utf-8").write(text)
PY
  office --convert-to pdf --outdir "$tmp" "$tmp/$name.fodt"
  mv "$tmp/$name.pdf" "docs/$name.pdf"
  echo "docs/$name.pdf"
done
