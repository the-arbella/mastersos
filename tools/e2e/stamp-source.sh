#!/usr/bin/env bash
# Writes .source-commit (untracked, shipped by labtest) for the `linux-bins` build: the commit HEAD names, which
# `arbella-os --version` and `mastersos-agent --version` then show. Refuses when core/ or tools/e2e/ has changes the
# commit does not contain, because labtest ships the working tree, not the commit.
#
# Usage: tools/e2e/stamp-source.sh, then labtest build_run(path=<this worktree>, targets="linux-bins").
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -n "$(git status --porcelain -- core tools/e2e)" ]; then
	echo "stamp-source.sh: core/ or tools/e2e/ has uncommitted changes; commit them first" >&2
	exit 1
fi
git rev-parse HEAD > .source-commit
echo "stamped $(cat .source-commit)"
