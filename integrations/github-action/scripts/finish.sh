#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Applies the scan result last, after the SARIF upload and the review, so a
# failing scan still reports its findings.
#   KESTIRO_EXIT_CODE  exit code recorded by run.sh
#   KESTIRO_FAIL_ON    the fail-on input (for the message)

set -eu

code="${KESTIRO_EXIT_CODE:-}"
case "$code" in
  '' | *[!0-9]*)
    printf '::error title=Kestiro::no result was recorded\n' >&2
    exit 2
    ;;
esac
case "$code" in
  0) exit 0 ;;
  1)
    printf '::error title=Kestiro::Kestiro found findings at or above "%s". See the code scanning results or the SARIF file.\n' "${KESTIRO_FAIL_ON:-high}" >&2
    exit 1
    ;;
  4)
    printf '::error title=Kestiro::The scan finished only in part; its results are incomplete. The log of the scan step says what is missing.\n' >&2
    exit 4
    ;;
  *) exit "$code" ;;
esac
