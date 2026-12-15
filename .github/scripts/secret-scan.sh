#!/usr/bin/env bash
# gitleaks over a range of commits, in a throwaway container, on the machine that runs this (the self-hosted M4: no
# GitHub-hosted runner). Tasks 2319 and 3560.
#   .github/scripts/secret-scan.sh <git log range, for example base..head, or one commit>
# The runner only starts the container. gitleaks runs in it as an ordinary user (never root, no capabilities), under an
# init, with no network. The container sees the checkout (with its .git) read-only and nothing else of the machine: no
# home folder, no ~/.ssh, no ~/.config, no Janus folder, no Docker socket, no secret, no variable of the runner.
# Fails on any finding. Docker context: DOCKER_CONTEXT, default desktop-linux.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
range=${1:?usage: $0 <git log range>}
case "$range" in -*|*[!0-9A-Za-z._/^~-]*) echo "not a range of commits: $range" >&2; exit 2 ;; esac
# The image is named by the digest of its multi-platform index: a tag moves, a digest does not. To update:
# docker --context desktop-linux buildx imagetools inspect ghcr.io/gitleaks/gitleaks:<version>, copy its `Digest:` here.
image='ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f'
# gitleaks reads the commits with git. If git fails in the container, gitleaks says so, scans nothing and still ends
# with 0: that must not count as a clean scan. So the commits are counted here first, and the log of gitleaks is checked.
test -d .git || { echo "no .git folder here (a worktree?): the container would not see the history" >&2; exit 2; }
expected=$(git rev-list --count "$range" --)
echo "Scanning $range ($expected commits)"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
code=0
# safe.directory: the checkout belongs to the user of the runner, not to the user in the container
docker --context "${DOCKER_CONTEXT:-desktop-linux}" run --rm --init --network none \
  --user 65534:65534 --cap-drop ALL --security-opt no-new-privileges --pids-limit 1024 \
  -e HOME=/tmp -e NO_COLOR=1 -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
  -v "$PWD":/repo:ro -w /repo "$image" git /repo --log-opts="$range" --redact --no-banner --no-color --exit-code 1 2>&1 | tee "$log" || code=${PIPESTATUS[0]}
[ "$code" -eq 0 ] || exit "$code"
if grep -q "ERR" "$log"; then echo "gitleaks reported an error: not a clean scan" >&2; exit 3; fi
if [ "$expected" -gt 0 ] && ! grep -Eq "[1-9][0-9]* commits scanned" "$log"; then
  echo "gitleaks scanned no commit of the $expected in the range: not a clean scan" >&2; exit 3
fi
