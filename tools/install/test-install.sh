#!/usr/bin/env bash
# Tests tools/install/install.sh against a release served from this computer (python3 -m http.server).
#
#   test-install.sh                      a fake release: stub binaries that print "arbella-os 0.0.0-stub", tag cli-test
#   test-install.sh <RELEASE DIR> <TAG>  real assets: the directory holds arbella-os-<target>.tar.gz and SHA256SUMS
#
# Each case runs with its own empty HOME, so nothing outside a temporary directory is touched.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
installer=$here/install.sh

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

[ -f "$installer" ] || fail "no installer at $installer"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck "$installer" "$here/test-install.sh"
  pass "shellcheck"
elif [ "${MASTERSOS_INSTALL_TEST_REQUIRE_SHELLCHECK:-}" = 1 ]; then
  fail "shellcheck is not installed"
else
  echo "note: shellcheck not installed, skipped"
fi

tmp=$(mktemp -d)
server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

www=$tmp/www
mkdir -p "$www"

if [ $# -eq 0 ]; then
  tag=cli-test
  expect='^arbella-os 0\.0\.0-stub$'
  mkdir -p "$www/$tag" "$tmp/stub"
  printf '#!/bin/sh\necho "arbella-os 0.0.0-stub"\n' >"$tmp/stub/arbella-os"
  chmod 755 "$tmp/stub/arbella-os"
  for target in aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    tar -czf "$www/$tag/arbella-os-$target.tar.gz" -C "$tmp/stub" arbella-os
  done
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$www/$tag" && sha256sum -- *.tar.gz >SHA256SUMS)
  else
    (cd "$www/$tag" && shasum -a 256 -- *.tar.gz >SHA256SUMS)
  fi
elif [ $# -eq 2 ]; then
  tag=$2
  expect='^arbella-os [0-9]'
  [ -f "$1/SHA256SUMS" ] || fail "no SHA256SUMS in $1"
  mkdir -p "$www/$tag"
  cp "$1"/* "$www/$tag/"
else
  echo "usage: $0 [<RELEASE DIR> <TAG>]" >&2
  exit 2
fi

# The latest release, as GitHub's API serves it. GitHub's release list is not in publish order (an older cli-*
# release can come before the newest), so the installer reads only this.
printf '{"tag_name": "%s", "draft": false, "prerelease": false}\n' "$tag" >"$www/latest.json"

# The tampered copy: every line of SHA256SUMS names another hash
mkdir -p "$www/tampered/$tag"
cp "$www/$tag"/* "$www/tampered/$tag/"
awk '{ print "0000000000000000000000000000000000000000000000000000000000000000  " $2 }' \
  "$www/$tag/SHA256SUMS" >"$www/tampered/$tag/SHA256SUMS"

python3 -I "$here/fake-release.py" "$www" "$tmp/port" >"$tmp/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 50); do
  [ -s "$tmp/port" ] && break
  sleep 0.1
done
[ -s "$tmp/port" ] || fail "the local release server did not start"
base=http://127.0.0.1:$(cat "$tmp/port")

# run_install <home> <log> [installer args...]: the installer as IT runs it (`curl … | sh -s -- …`);
# release_base=<url> serves another copy of the release (empty: none, as for IT), latest_api=<url> another latest release
run_install() {
  local home=$1 log=$2
  shift 2
  mkdir -p "$home"
  HOME=$home MASTERSOS_RELEASE_BASE=${release_base-$base} MASTERSOS_LATEST_API=${latest_api:-$base/releases/latest} \
    sh -s -- "$@" <"$installer" >"$log" 2>&1
}

# 1. A given version: the program installed, the absolute path and the version printed; a mastersos-sign left in the
# same folder by an earlier installer is removed, with one line saying so
home=$tmp/home1
mkdir -p "$home/.local/bin"
printf '#!/bin/sh\necho stale\n' >"$home/.local/bin/mastersos-sign"
chmod 755 "$home/.local/bin/mastersos-sign"
printf '#!/bin/sh\necho "mastersos 0.0.0-old-name"\n' >"$home/.local/bin/mastersos"
chmod 755 "$home/.local/bin/mastersos"
run_install "$home" "$tmp/1.log" --version "$tag" || { cat "$tmp/1.log"; fail "install --version $tag"; }
[ -x "$home/.local/bin/arbella-os" ] || { cat "$tmp/1.log"; fail "arbella-os not installed"; }
[ ! -e "$home/.local/bin/mastersos-sign" ] || { cat "$tmp/1.log"; fail "stale mastersos-sign not removed"; }
[ "$(grep -c 'mastersos-sign' "$tmp/1.log")" = 1 ] || { cat "$tmp/1.log"; fail "removal not reported in exactly one line"; }
grep -qF "Removed the old $home/.local/bin/mastersos-sign (now part of arbella-os)" "$tmp/1.log" \
  || { cat "$tmp/1.log"; fail "removal message missing"; }
[ ! -e "$home/.local/bin/mastersos" ] || { cat "$tmp/1.log"; fail "the old mastersos program not removed"; }
grep -qF "Removed the old $home/.local/bin/mastersos (the program is called arbella-os now)" "$tmp/1.log" \
  || { cat "$tmp/1.log"; fail "removal of mastersos not reported"; }
"$home/.local/bin/arbella-os" --version | grep -Eq "$expect" || fail "installed arbella-os --version"
grep -qF "$home/.local/bin/arbella-os" "$tmp/1.log" || { cat "$tmp/1.log"; fail "installed path not printed"; }
grep -Eq "$expect" "$tmp/1.log" || { cat "$tmp/1.log"; fail "version not printed"; }
pass "install --version $tag"

# 2. Over an older installed copy (an upgrade): the installed arbella-os is the archive's, never the older one;
# with nothing stale left, the installer says nothing about mastersos-sign
printf '#!/bin/sh\necho "arbella-os 0.0.0-old"\n' >"$home/.local/bin/arbella-os"
chmod 755 "$home/.local/bin/arbella-os"
run_install "$home" "$tmp/2.log" --version "$tag" || { cat "$tmp/2.log"; fail "reinstall"; }
installed=$("$home/.local/bin/arbella-os" --version)
case $installed in *-old*) fail "upgrade left the older arbella-os: $installed" ;; esac
printf '%s\n' "$installed" | grep -Eq "$expect" || fail "upgrade: installed arbella-os prints: $installed"
if grep -q 'mastersos-sign' "$tmp/2.log"; then cat "$tmp/2.log"; fail "installer names mastersos-sign with nothing to remove"; fi
pass "upgrade over an older copy"

# 3. No version: the latest release
home=$tmp/home3
run_install "$home" "$tmp/3.log" || { cat "$tmp/3.log"; fail "install the newest"; }
grep -qF "$tag" "$tmp/3.log" || { cat "$tmp/3.log"; fail "newest release was not $tag"; }
[ -x "$home/.local/bin/arbella-os" ] || fail "newest: not installed"
pass "install the newest release"

# 4. A tampered SHA256SUMS: refused, nothing installed
home=$tmp/home4
if release_base=$base/tampered run_install "$home" "$tmp/4.log" --version "$tag"; then
  cat "$tmp/4.log"
  fail "tampered SHA256SUMS accepted"
fi
grep -qi 'sha-256' "$tmp/4.log" || { cat "$tmp/4.log"; fail "tampered: no checksum message"; }
if [ -e "$home/.local/bin/arbella-os" ]; then
  fail "tampered: something was installed"
fi
pass "tampered SHA256SUMS refused, nothing installed"

# 5. A version that does not exist: refused, nothing installed
home=$tmp/home5
if run_install "$home" "$tmp/5.log" --version cli-ffffffffffff; then
  cat "$tmp/5.log"
  fail "missing release accepted"
fi
[ ! -e "$home/.local/bin/arbella-os" ] || fail "missing release: something was installed"
pass "missing release refused"

# 6. A version that is not a cli-* tag: refused before any download
home=$tmp/home6
if run_install "$home" "$tmp/6.log" --version ../evil; then
  fail "bad version accepted"
fi
grep -q 'cli-' "$tmp/6.log" || { cat "$tmp/6.log"; fail "bad version: no hint"; }
pass "bad version refused"

# 7. A version with a newline in it: refused as a whole, not line by line
home=$tmp/home7
if run_install "$home" "$tmp/7.log" --version "$tag
../evil"; then
  cat "$tmp/7.log"
  fail "version with a newline accepted"
fi
grep -q 'must look like' "$tmp/7.log" || { cat "$tmp/7.log"; fail "newline version: not refused as a bad version"; }
[ ! -e "$home/.local/bin/arbella-os" ] || fail "newline version: something was installed"
pass "version with a newline refused"

# 8. Without the test override, plain http is refused before anything is downloaded
home=$tmp/home8
if release_base='' run_install "$home" "$tmp/8.log"; then
  cat "$tmp/8.log"
  fail "http release list accepted without the override"
fi
grep -q 'only https://' "$tmp/8.log" || { cat "$tmp/8.log"; fail "http: no https message"; }
pass "plain http refused without MASTERSOS_RELEASE_BASE"

# 9. The latest release cannot be read (GitHub's anonymous rate limit answers 403): a clear message
home=$tmp/home9
if latest_api=$base/no-such-release run_install "$home" "$tmp/9.log"; then
  fail "unreadable latest release accepted"
fi
grep -q 'GitHub limits anonymous lookups' "$tmp/9.log" || { cat "$tmp/9.log"; fail "latest error: no rate-limit hint"; }
pass "unreadable latest release explained"

# 10. GitHub's latest release is not a command line release (an image took latest): refused, naming the cause
mkdir -p "$www/image-latest/releases"
printf '{"tag_name": "image-release-20261201.1", "draft": false, "prerelease": false}\n' >"$www/image-latest/releases/latest"
home=$tmp/home10
if latest_api=$base/image-latest/releases/latest run_install "$home" "$tmp/10.log"; then
  fail "an image release as latest accepted"
fi
grep -qF 'the latest release is image-release-20261201.1, not a command line release' "$tmp/10.log" \
  || { cat "$tmp/10.log"; fail "image as latest: no clear message"; }
[ ! -e "$home/.local/bin/arbella-os" ] || fail "image as latest: something installed"
pass "an image release as latest refused"

echo "all install.sh tests passed"
