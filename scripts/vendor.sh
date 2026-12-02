#!/usr/bin/env bash
# Downloads pinned frontend libraries into web/static/vendor and verifies them
# against web/static/vendor/SHA256SUMS. No npm, no bundler.
#
#   scripts/vendor.sh                # download + verify
#   scripts/vendor.sh --update-sums  # download + rewrite SHA256SUMS (after a version bump)
#
# To upgrade a library: change its version below, run with --update-sums,
# review the diff, commit.
set -euo pipefail

HTMX=2.0.11
ALPINE=3.17.6
UPLOT=1.6.32
INTER=5.3.0

CDN=https://cdn.jsdelivr.net/npm
DEST="$(cd "$(dirname "$0")/.." && pwd)/web/static/vendor"

FILES=(
  "htmx.min.js                  $CDN/htmx.org@$HTMX/dist/htmx.min.js"
  "alpine-csp.min.js            $CDN/@alpinejs/csp@$ALPINE/dist/cdn.min.js"
  "uplot.min.js                 $CDN/uplot@$UPLOT/dist/uPlot.iife.min.js"
  "uplot.min.css                $CDN/uplot@$UPLOT/dist/uPlot.min.css"
  "inter-latin-wght.woff2       $CDN/@fontsource-variable/inter@$INTER/files/inter-latin-wght-normal.woff2"
)

mkdir -p "$DEST"
for entry in "${FILES[@]}"; do
  read -r name url <<<"$entry"
  echo "fetch $name"
  curl -fsSL --retry 3 -o "$DEST/$name.tmp" "$url"
  mv "$DEST/$name.tmp" "$DEST/$name"
done

cd "$DEST"
if [[ "${1:-}" == "--update-sums" ]]; then
  shasum -a 256 $(for e in "${FILES[@]}"; do read -r n _ <<<"$e"; echo "$n"; done) > SHA256SUMS
  echo "wrote SHA256SUMS"
else
  shasum -a 256 -c SHA256SUMS
fi
