#!/usr/bin/env bash
# Checks web/ against the strict CSP and the "no CDN" rule:
#   - no inline <style> blocks or style="" attributes
#   - no inline <script> (every script has a src)
#   - no on*="" event handler attributes and no javascript: URLs
#   - no http(s) URLs in src, href, url() or @import (everything is same-origin)
# Run from the repository root: tests/web/check-static.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

fail=0
report() { echo "web: $1"; fail=1; }

mapfile -t html < <(find web -name '*.html' -type f | sort)
mapfile -t css < <(find web -name '*.css' -type f | sort)
mapfile -t js < <(find web -name '*.js' -type f | sort)

for f in "${html[@]}"; do
  grep -niE '<style[ >]' "$f" && report "$f has an inline <style> block"
  grep -niE '[[:space:]]style[[:space:]]*=' "$f" && report "$f has a style attribute"
  grep -niE '<script([^>]*)>' "$f" | grep -viE '<script[^>]*[[:space:]]src=' && report "$f has an inline <script>"
  grep -niE '[[:space:]]on[a-z]+[[:space:]]*=' "$f" && report "$f has an inline event handler"
  grep -niE 'javascript:' "$f" && report "$f has a javascript: URL"
  grep -niE '(src|href|action|srcset)[[:space:]]*=[[:space:]]*"(https?:)?//' "$f" && report "$f loads something from another origin"
done
for f in "${css[@]}"; do
  grep -niE 'url\([[:space:]]*["'\'']?(https?:)?//' "$f" && report "$f loads something from another origin"
  grep -niE '@import' "$f" && report "$f uses @import"
  grep -niE '(box|text)-shadow|gradient\(' "$f" && report "$f uses a shadow or gradient (the design has none)"
done
for f in "${js[@]}"; do
  grep -nE '(https?:)?//[a-z0-9.-]+\.[a-z]{2,}' "$f" | grep -vE '^\s*[0-9]+:\s*//' && report "$f references another origin"
  grep -nE '\beval\(|new Function\(|innerHTML\s*=' "$f" && report "$f uses eval, new Function or innerHTML"
done

if [ "$fail" -ne 0 ]; then
  echo "web: static checks failed"
  exit 1
fi
echo "web: ${#html[@]} pages, ${#css[@]} stylesheets and ${#js[@]} scripts pass the CSP and no-CDN checks"
