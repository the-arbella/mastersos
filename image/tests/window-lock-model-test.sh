#!/usr/bin/env bash
# The signed-in kiosk window's lock, its pure logic (window-lock-model.js): which window is the kiosk window, what happens
# to a new window, to focus, and which keybindings are blocked. Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/mastersos-managed@mastersos.org/window-lock-model.js "$tmp/window-lock-model.mjs"
MASTERSOS_WINDOW_LOCK_MODEL_MJS="$tmp/window-lock-model.mjs" node --test image/tests/window-lock-model-test.mjs
