#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Runs Kestiro for the GitHub Action and records the outputs. It does not
# fail the job when findings reach fail-on: it records the exit code, so the
# SARIF upload and the pull request review still run, and finish.sh applies
# the result last.
#
# Settings (environment variables; action.yml maps its inputs to these):
#   KESTIRO_BIN           kestiro binary (default: kestiro on PATH)
#   KESTIRO_MODE          scan | sbom | mcp-audit (default scan)
#   KESTIRO_PATH          folder to check (default .)
#   KESTIRO_FAIL_ON       critical | high | medium | low | none (default high)
#   KESTIRO_FAIL_ON_UNCONFIRMED  true | false: Unconfirmed findings fail the job too (default false)
#   KESTIRO_DIFF_BASE     only scan files changed since this git ref
#   KESTIRO_SCOPE         scope file (out-of-scope paths, checks, CWEs)
#   KESTIRO_PROFILE       scan profile (a built-in one, or a file in the repository)
#   KESTIRO_SUPPRESSIONS  suppressions file (accepted risks)
#   KESTIRO_BUDGET        model spending cap in USD for this run
#   KESTIRO_MODEL_REVIEW  true | false: let a configured model review the code (default true)
#   KESTIRO_OUTPUT_DIR    where reports go (default: $RUNNER_TEMP/kestiro)
# Outputs (to $GITHUB_OUTPUT): sarif-file, sbom-file, findings-count, exit-code.

set -eu

say() { printf '%s\n' "$*" >&2; }
fail() {
  printf '::error title=Kestiro::%s\n' "$*" >&2
  exit 2
}
output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  fi
  say "$1=$2"
}
# safe_path keeps a path from being read as a flag.
safe_path() {
  case "$1" in
    -*) printf './%s' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

kestiro="${KESTIRO_BIN:-kestiro}"
mode="${KESTIRO_MODE:-scan}"
path="$(safe_path "${KESTIRO_PATH:-.}")"
fail_on="${KESTIRO_FAIL_ON:-high}"
fail_unconfirmed="${KESTIRO_FAIL_ON_UNCONFIRMED:-false}"
diff_base="${KESTIRO_DIFF_BASE:-}"
scope="${KESTIRO_SCOPE:-}"
profile="${KESTIRO_PROFILE:-}"
suppressions="${KESTIRO_SUPPRESSIONS:-}"
budget="${KESTIRO_BUDGET:-}"
model_review="${KESTIRO_MODEL_REVIEW:-true}"
out_dir="${KESTIRO_OUTPUT_DIR:-${RUNNER_TEMP:-.}/kestiro}"

case "$mode" in
  scan | sbom | mcp-audit) ;;
  *) fail "mode must be scan, sbom or mcp-audit (got \"$mode\")" ;;
esac
case "$fail_on" in
  critical | high | medium | low | none) ;;
  '') fail_on=none ;;
  *) fail "fail-on must be critical, high, medium, low or none (got \"$fail_on\")" ;;
esac
case "$fail_unconfirmed" in
  true | false) ;;
  *) fail "fail-on-unconfirmed must be true or false" ;;
esac
case "$diff_base" in
  -*) fail "diff-base must be a git ref (got \"$diff_base\")" ;;
esac
case "$profile" in
  -* | *[!a-z0-9-]*) fail "profile must be small letters, digits and dashes (got \"$profile\")" ;;
esac
case "$budget" in
  '') ;;
  *[!0-9.]* | .* | *.*.*) fail "budget must be a number of US dollars (got \"$budget\")" ;;
esac
case "$model_review" in
  true | false) ;;
  *) fail "model-review must be true or false" ;;
esac
[ -d "$path" ] || fail "the folder \"$path\" does not exist"

mkdir -p "$out_dir"
export KESTIRO_NO_UPDATE=1

sarif=""
sbom=""
set --
case "$mode" in
  scan | mcp-audit)
    sarif="$out_dir/kestiro.sarif"
    set -- "$@" scan "$path" --format sarif -o "$sarif"
    if [ "$mode" = "mcp-audit" ]; then
      set -- "$@" --only mcp,ai
    fi
    if [ "$fail_on" != "none" ]; then
      set -- "$@" --fail-on "$fail_on"
      if [ "$fail_unconfirmed" = "true" ]; then set -- "$@" --fail-on-unconfirmed; fi
    fi
    if [ -n "$diff_base" ]; then set -- "$@" --diff "$diff_base"; fi
    if [ -n "$scope" ]; then set -- "$@" --scope "$(safe_path "$scope")"; fi
    if [ -n "$profile" ] && [ "$mode" = "scan" ]; then set -- "$@" --profile "$profile"; fi
    if [ -n "$suppressions" ]; then set -- "$@" --suppressions "$(safe_path "$suppressions")"; fi
    if [ "$model_review" = "false" ]; then set -- "$@" --no-review; fi
    if [ -n "$budget" ]; then set -- "$@" --budget "$budget"; fi
    ;;
  sbom)
    sbom="$out_dir/kestiro.cdx.json"
    "$kestiro" sbom generate "$path" -o "$sbom" || fail "could not write the SBOM"
    set -- "$@" sbom check "$path" --sbom "$sbom"
    if [ "$fail_on" != "none" ]; then set -- "$@" --fail-on "$fail_on"; else set -- "$@" --fail-on none; fi
    ;;
esac

say "Running: kestiro $*"
set +e
"$kestiro" "$@"
code=$?
set -e

count=0
if [ -n "$sarif" ] && [ -f "$sarif" ]; then
  count="$(grep -o '"ruleId"' "$sarif" | wc -l | tr -d ' ')"
  output sarif-file "$sarif"
else
  output sarif-file ""
fi
output sbom-file "$sbom"
output findings-count "$count"
output exit-code "$code"

case "$code" in
  0 | 1 | 4) exit 0 ;; # finish.sh applies fail-on and partial results
  3) fail "Kestiro refused to run (exit code 3); see the message above" ;;
  *) fail "Kestiro stopped with exit code $code; see the message above" ;;
esac
