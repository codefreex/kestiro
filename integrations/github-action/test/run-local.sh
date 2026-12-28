#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Runs the Action's steps the way action.yml does, without GitHub: install,
# run, review, finish. Use it to try the Action against a local release
# folder and a local GitHub API stand-in (the Go test
# pkg/codehost/action_test.go of the command-line program does exactly that).
#
#   KESTIRO_VERSION=0.1.0 KESTIRO_RELEASE_BASE_URL=http://127.0.0.1:8080 \
#   GITHUB_WORKSPACE=/path/to/repo sh integrations/github-action/test/run-local.sh
#
# Run it from the top folder of the repository. The release must be signed: for
# one you signed yourself, also set KESTIRO_PUBLIC_KEY.
#
# Every setting of the scripts can be given as an environment variable (see
# the top of each script). GITHUB_OUTPUT, GITHUB_PATH and RUNNER_TEMP default
# to files in a new temporary folder. The SARIF upload and artifact upload
# steps belong to GitHub and are not run here. The exit code is the one the
# Action's last step would return.

set -eu

here="$(cd "$(dirname "$0")" && pwd)"
scripts="$here/../scripts"

work="${KESTIRO_LOCAL_WORK:-}"
if [ -z "$work" ]; then
  work="$(mktemp -d 2>/dev/null || mktemp -d -t kestiro-action.XXXXXX)"
fi
GITHUB_OUTPUT="${GITHUB_OUTPUT:-$work/github_output}"
GITHUB_PATH="${GITHUB_PATH:-$work/github_path}"
RUNNER_TEMP="${RUNNER_TEMP:-$work/runner_temp}"
export GITHUB_OUTPUT GITHUB_PATH RUNNER_TEMP
mkdir -p "$RUNNER_TEMP"
: >>"$GITHUB_OUTPUT"
: >>"$GITHUB_PATH"

last() { sed -n "s/^$1=//p" "$GITHUB_OUTPUT" | tail -n 1; }

echo "== install" >&2
sh "$scripts/install.sh"
KESTIRO_BIN="$(last kestiro)"
export KESTIRO_BIN

echo "== run" >&2
if [ -n "${GITHUB_WORKSPACE:-}" ]; then
  cd "$GITHUB_WORKSPACE"
fi
sh "$scripts/run.sh"
KESTIRO_SARIF_FILE="$(last sarif-file)"
export KESTIRO_SARIF_FILE

echo "== review" >&2
sh "$scripts/review.sh"

echo "== finish" >&2
KESTIRO_EXIT_CODE="$(last exit-code)"
export KESTIRO_EXIT_CODE
sh "$scripts/finish.sh"
