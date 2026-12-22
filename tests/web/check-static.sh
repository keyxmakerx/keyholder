#!/usr/bin/env bash
# Checks web/ and the askama templates against the strict CSP and the design rules:
#   - no inline <style>, style attributes, inline <script>, event handlers or javascript: URLs
#   - nothing loaded from another origin (any quoting, any URL attribute, CSS url() and @import)
#   - no shadows, gradients or emoji
#   - text and control edges have enough contrast, light and dark
# Run from anywhere: tests/web/check-static.sh
set -euo pipefail
exec python3 -I "$(dirname "$0")/check_static.py"
