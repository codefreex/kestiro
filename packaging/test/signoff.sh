#!/usr/bin/env bash
# Kestiro Copyright 2026
# SPDX-License-Identifier: Apache-2.0
#
# Tries scripts/check-signoff on a real Git repository made for this test.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check="$here/../../scripts/check-signoff"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
cd "$dir"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q -b main .
git config user.name "Ada Example"
git config user.email ada@example.com
git config commit.gpgsign false
n=0 bad=0
commit() { n=$((n + 1)); echo "$n" > "file$n"; git add .; git commit -q "$@"; }
expect() { # name, exit code, text, arguments
  local name="$1" want="$2" text="$3" out code=0; shift 3
  out="$(bash "$check" "$@" 2>&1)" || code=$?
  if [ "$code" != "$want" ] || [[ "$out" != *"$text"* ]]; then
    printf 'FAIL %s: exit %s, want %s with "%s"\n%s\n' "$name" "$code" "$want" "$text" "$out"; bad=1
  else
    echo "ok   $name"
  fi
}
branch() { git checkout -q -B "$1" main; }

commit -m "start, before the rule"
branch good; commit -s -m "one"; commit -s -m "two"
expect "two signed commits" 0 "All 2 commits" main good
expect "nothing new" 0 "All 0 commits" main main
branch none; commit -s -m "signed"; commit -m "forgotten"
expect "one is missing" 1 "forgotten" main none
branch other; commit -m "for somebody else" -m "Signed-off-by: Bob Example <bob@example.com>"
expect "signed by somebody else" 1 "for somebody else" main other
branch both; commit -m "both" -m "Signed-off-by: Bob Example <bob@example.com>
Signed-off-by: ada example <Ada@Example.com>"
expect "the author among others, other case" 0 "All 1" main both
branch noname; commit -m "no name" -m "Signed-off-by: <ada@example.com>"
expect "no name" 1 "no name" main noname
branch quoted; commit -m "in the text" -m "Signed-off-by: Ada Example <ada@example.com>" -m "is what you write."
expect "only mentioned in the text" 1 "in the text" main quoted
branch part; commit -m "a part of the address" -m "Signed-off-by: Ada Example <da@example.com>"
expect "a part of the address" 1 "address" main part
branch merged; commit -s -m "mine"; git checkout -q main; commit -s -m "theirs"; git checkout -q merged
git merge -q --no-edit main
expect "a merge commit needs none" 0 "All 1" main merged
branch strange; commit -m $'x\e]0;owned\a $(touch pwned) `id`'
expect "a strange title is only shown" 1 "not signed off" main strange
[ ! -e pwned ] || { echo "FAIL the title was run"; bad=1; }
bash "$check" main strange 2>&1 | grep -q $'\e' && { echo "FAIL the title reached the terminal"; bad=1; }
git rebase -q --signoff main none
expect "after git rebase --signoff" 0 "All 2" main none
expect "an unknown commit" 2 "no commit" nothing good
expect "no argument" 2 "scripts/check-signoff"
exit "$bad"
