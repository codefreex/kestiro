#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Builds one pull request review from the SARIF report and, only when the
# automation level allows it, posts it.
#
# Posting comments on a pull request is an outward action. It happens only
# when KESTIRO_AUTOMATION_LEVEL is "act and tell me" or "fully automatic".
# At any lower level the review is written to a file (uploaded as a build
# artifact by action.yml) and this step says why it was not posted. The
# kestiro command checks the level again before it posts anything.
#
# Settings (environment variables; action.yml maps its inputs to these):
#   KESTIRO_BIN               kestiro binary (default: kestiro on PATH)
#   KESTIRO_PR_REVIEW         true | false (default false)
#   KESTIRO_SARIF_FILE        the SARIF report from run.sh
#   KESTIRO_PR_REVIEW_MAX     most inline comments (default 50)
#   KESTIRO_BASELINE_SARIF    SARIF of findings that already existed (no comments for them)
#   KESTIRO_AUTOMATION_LEVEL  automation level (default "suggest")
#   KESTIRO_OUTPUT_DIR        where the review file goes (default: $RUNNER_TEMP/kestiro)
#   GITHUB_TOKEN              token for reading the pull request and posting (never printed)
#   GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL  set by GitHub
# Output (to $GITHUB_OUTPUT): review-payload.

set -eu

say() { printf '%s\n' "$*" >&2; }
fail() {
  printf '::error title=Kestiro review::%s\n' "$*" >&2
  exit 2
}
output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  fi
  say "$1=$2"
}

# Never let the token reach the log, even if something echoes it.
if [ -n "${GITHUB_TOKEN:-}" ]; then
  printf '::add-mask::%s\n' "$GITHUB_TOKEN"
fi

kestiro="${KESTIRO_BIN:-kestiro}"
enabled="${KESTIRO_PR_REVIEW:-false}"
sarif="${KESTIRO_SARIF_FILE:-}"
max="${KESTIRO_PR_REVIEW_MAX:-50}"
baseline="${KESTIRO_BASELINE_SARIF:-}"
level="${KESTIRO_AUTOMATION_LEVEL:-suggest}"
out_dir="${KESTIRO_OUTPUT_DIR:-${RUNNER_TEMP:-.}/kestiro}"
event="${GITHUB_EVENT_NAME:-}"

case "$enabled" in
  true) ;;
  false | '')
    say "Pull request review is off (pr-review: false)."
    exit 0
    ;;
  *) fail "pr-review must be true or false" ;;
esac
case "$event" in
  pull_request | pull_request_target) ;;
  *)
    say "::notice title=Kestiro review::Review comments are made only for pull_request events; this run is \"$event\"."
    exit 0
    ;;
esac
if [ -z "$sarif" ] || [ ! -f "$sarif" ]; then
  say "::notice title=Kestiro review::There is no SARIF report to review (mode sbom writes none)."
  exit 0
fi
case "$max" in
  '' | *[!0-9]*) fail "pr-review-max must be a whole number (got \"$max\")" ;;
esac
case "$baseline" in
  -*) baseline="./$baseline" ;;
esac

# The level, in lower case with single spaces.
norm="$(printf '%s' "$level" | tr '[:upper:]' '[:lower:]' | tr '\t' ' ' | tr -s ' ' | sed 's/^ //; s/ $//')"
post=false
case "$norm" in
  "act and tell me" | "fully automatic" | 3 | 4) post=true ;;
esac

mkdir -p "$out_dir"
payload="$out_dir/kestiro-review.json"
set -- findings review-comments --sarif "$sarif" --max "$max" --level "$level" --payload-out "$payload"
if [ -n "$baseline" ]; then
  set -- "$@" --baseline "$baseline"
fi
if [ "$post" = "true" ]; then
  set -- "$@" --post
fi

set +e
"$kestiro" "$@"
code=$?
set -e

if [ -f "$payload" ]; then
  output review-payload "$payload"
else
  output review-payload ""
fi

case "$code" in
  0) ;;
  3)
    say "::warning title=Kestiro review::Kestiro refused to post the review; it was saved as an artifact instead."
    exit 0
    ;;
  *) fail "building or posting the review failed (exit code $code); see the message above" ;;
esac
if [ "$post" = "true" ]; then
  say "Posted the Kestiro review to the pull request."
else
  say "::notice title=Kestiro review::The review was saved as an artifact and not posted, because the automation level is \"$level\". Pull request comments are posted only at \"act and tell me\" or higher."
fi
