#!/usr/bin/env bash
# Fetch the one ShellCheck release the image is linted with into <dir>/shellcheck (CI and the .labtest.yml suite both use it: versions
# disagree on what they report).
set -euo pipefail
dir=${1:?usage: shellcheck-get.sh <dir>}
version=0.11.0
sha256=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -fsSL -o "$tmp/sc.tar.xz" "https://github.com/koalaman/shellcheck/releases/download/v$version/shellcheck-v$version.linux.x86_64.tar.xz"
echo "$sha256  $tmp/sc.tar.xz" | sha256sum -c --quiet -
tar -xJf "$tmp/sc.tar.xz" -C "$tmp"
install -m 0755 "$tmp/shellcheck-v$version/shellcheck" "$dir/shellcheck"
