#!/usr/bin/env bash
# The language screen's Tab order (setup-focus.js): one stop per list, then the buttons. Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/mastersos-login@mastersos.org/setup-focus.js "$tmp/setup-focus.mjs"
MASTERSOS_SETUP_FOCUS_MJS="$tmp/setup-focus.mjs" node --test image/tests/setup-focus-test.mjs
