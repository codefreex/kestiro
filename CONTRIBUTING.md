# Contributing to Kestiro

Thank you for helping. Kestiro Copyright 2026; the source is under the
[Apache License 2.0](LICENSE), the name and logo are not (see
[TRADEMARKS.md](TRADEMARKS.md)), and sounds and 3D models have their own terms
(see [ASSETS.md](ASSETS.md)).

**You found a security flaw in Kestiro?** Do not open an issue or a pull
request. Follow [SECURITY.md](SECURITY.md).

## Before you write code

- For anything larger than a small fix, open an issue first and say what you
  want to change. That saves you work we could not accept.
- One pull request does one thing.
- Add a test that fails without your change.

## Sign off your commits

We ask for a sign-off instead of a contract. With it you say that you wrote the
change, or may pass it on, under the licence of this project: the exact words
are the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
You keep the copyright to your work.

Every commit needs a line with your real name and the email address of the
commit's author:

    Signed-off-by: Ada Example <ada@example.com>

Git writes it for you:

    git commit -s

Forgot it? Add it to every commit of your branch and push again:

    git rebase --signoff origin/main
    git push --force-with-lease

The check "Sign-off" of your pull request says which commits miss it. You can
run it yourself:

    bash scripts/check-signoff origin/main HEAD

## Build and test

You need Go (the version in `go.mod`), Node.js and pnpm. The build and the tests
look for some files beside the source folder, so the third line puts folders next
to your clone: clone into a folder of its own. On Windows use Git Bash.

    mkdir kestiro-work && cd kestiro-work
    git clone https://github.com/codefreex/kestiro && cd kestiro
    cp -R shared/assets shared/docs shared/examples shared/integrations sdks ..
    pnpm install && pnpm -r build
    go build ./cmd/kestiro
    go vet ./... && go test -short ./...
    pnpm -r test

After you change a command or its `--json` output:

    go run ./scripts/gendocs
    go run ./scripts/genschemas

## What we check

- `gofmt`, `go vet`, all tests, and that Kestiro runs on Linux, macOS and Windows.
- **Licences.** New dependencies must be under MIT, BSD, Apache-2.0, ISC or
  MPL-2.0. We cannot take code under the GPL or AGPL, or code copied from a
  project whose licence does not allow it. The maintainers check the licences and
  write `NOTICE` and `THIRD_PARTY_LICENSES` again before each release, so you do
  not need to change these two files.
- **No secrets.** Never commit a real key, password, customer name or address,
  also not in a test. Use made-up values.
- **Honest words.** Kestiro says "verified" only for what was reproduced, and
  "not reproduced" instead of "false positive". Text people read is plain
  English.
- **Rules that protect people stay.** A change may not weaken a test, skip an
  approval, or let Kestiro test a target its user did not register.

## New files

Start a new source file with:

    // Kestiro Copyright 2026
    // SPDX-License-Identifier: Apache-2.0

If you change a file that came from another project, keep its notice and add a
line that says what you changed.
