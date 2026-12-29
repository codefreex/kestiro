# Kestiro GitHub Action

Scan a repository with Kestiro on every push and pull request, send the results to GitHub code scanning, and (if you turn it on) get one pull request review with an inline comment for each new finding on the lines the pull request changes.

## Usage

**The first release is not out yet.** This works from the first release on.

```yaml
name: Kestiro
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
  pull-requests: write     # only needed to post review comments

jobs:
  kestiro:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0            # needed for diff-base
      - uses: codefreex/kestiro/integrations/github-action@<commit-sha>
        with:
          version: "0.1.0"
          fail-on: high
          pr-review: true
          pr-review-max: 50
          automation-level: suggest   # "act and tell me" posts the comments
```

Pin the Action itself to a full commit SHA, not a branch or tag.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `version` | `0.1.0` | Kestiro release to install. Required. `latest` is refused, so every run installs the same checked build. Raise it when you upgrade. |
| `public-key` | Kestiro's release key | Base64 Ed25519 public key that must have signed the release. Without a good signature nothing is installed. Change it only for a release you signed yourself; the log then says so. |
| `release-url` | empty | Release folder to download from instead of GitHub releases (a mirror). Must use https. |
| `mode` | `scan` | `scan` (code, secrets, dependencies, config, CI, AI), `sbom` (writes a CycloneDX SBOM and checks dependencies and licenses) or `mcp-audit` (the repository's MCP server and AI agent settings). |
| `path` | `.` | Folder to check, relative to the repository root. |
| `fail-on` | `high` | Fail the job when a finding at or above this severity is Likely, Confirmed or reached by untrusted input: `critical`, `high`, `medium`, `low` or `none`. |
| `fail-on-unconfirmed` | `false` | Fail the job on every open finding at or above `fail-on`, the Unconfirmed ones too. For `scan` and `mcp-audit`. |
| `diff-base` | empty | Only scan files changed since this git ref, for example `origin/main`. Check out with `fetch-depth: 0`. |
| `baseline-sarif` | empty | SARIF report of findings that already existed. They get no pull request comments. |
| `scope` | empty | Scope file listing out-of-scope paths, checks, kinds or CWEs. |
| `profile` | empty | Scan profile: a built-in one or the name of a file in your repository (`kestiro profile list` shows them). With `diff-base`, the profile is read as it was before the change. |
| `suppressions` | empty | Suppressions file of accepted risks, each with a reason, an approver and an expiry. |
| `budget` | empty | Most a configured model review may spend in this run, in US dollars. |
| `model-review` | `true` | Let a configured model review the code as well as the pattern checks. With no model set up, only the pattern checks run. |
| `upload-sarif` | `true` | Upload the SARIF report to GitHub code scanning. |
| `pr-review` | `false` | On pull requests, build one review with an inline comment for each new finding on the changed lines. |
| `pr-review-max` | `50` | Most inline comments in the review. The most severe findings are kept; the rest are counted in the review summary. |
| `automation-level` | `suggest` | How far Kestiro may act: `watch only`, `suggest`, `ask first`, `act and tell me` or `fully automatic`. Review comments are posted only at `act and tell me` or higher. |
| `github-token` | `${{ github.token }}` | Token used to read the pull request and post the review. |

## Outputs

| Output | What it holds |
| --- | --- |
| `sarif-file` | Path of the SARIF report (empty in `sbom` mode). |
| `sbom-file` | Path of the CycloneDX SBOM (`sbom` mode). |
| `review-payload` | Path of the pull request review JSON, when `pr-review` is on. |
| `findings-count` | Number of results in the SARIF report. |
| `exit-code` | Kestiro's exit code: 0 clean, 1 findings at or above `fail-on`, 4 partial results, also when a check could not run (for example because the advisory lists did not answer). The job fails on 4 too, and the log says what is missing. |

## Safety rules

- **The release is checked before it runs.** The Action downloads the archive for your system and `checksums.txt` from the release you pinned. It checks that `checksums.txt` is signed with Kestiro's release key, and installs the binary only if its SHA-256 matches that signed list. If any check fails, or the release has no signature, nothing is installed and the job stops. The check cannot be turned off, and it needs OpenSSL 3, which the runners of GitHub have.
- **Posting comments is an outward action, so it is off unless you allow it.** With `pr-review: true` and the default automation level (`suggest`), Kestiro builds the review, saves it as a build artifact, and the step says why it was not posted. It posts only when `automation-level` is `act and tell me` or `fully automatic`. The `kestiro` command checks the level again before it posts.
- **One review, replaced each run.** Kestiro posts one review per run and replaces its own earlier review on the same pull request (the old summary says it was replaced and its comments are removed). Reviews written by anyone else are never changed.
- **Scanner and model text is made safe.** Before anything is posted, links and images are removed, HTML is stripped, `@mentions` and `#123` references are defused so nobody is notified, code blocks are collapsed, and each comment is kept short.
- **Secrets stay out of logs and scripts.** The token comes only from the `github-token` input (or `secrets.*` you pass to it), reaches the scripts as an environment variable, is masked in the log, and is never printed. No input is written into a shell script, so input text cannot run as code.
- **Findings still fail the job, last.** When findings reach `fail-on`, the job fails only after the SARIF upload and the review, so you always see the results.
- **What did not count is said.** An Unconfirmed finding fails the job only when Kestiro followed untrusted input all the way to the dangerous line. When there are others at or above `fail-on`, a warning on the page of the run says how many, also when the job passes.
- **Proof labels are honest.** Comments say Likely (two signals agree) or Unconfirmed (one signal). Confirmed appears only for a finding Kestiro reproduced and backed with a signed proof.

## Third-party actions

The SARIF upload uses `github/codeql-action/upload-sarif` and the review artifact uses `actions/upload-artifact`, both pinned to full commit SHAs in `action.yml` (v4.39.7 and v7.0.2 when this Action was written). Update the SHAs, not tags, when you move to newer versions.

## Running the scripts without GitHub

The steps are small POSIX shell scripts in `scripts/` (`install.sh`, `run.sh`, `review.sh`, `finish.sh`). `test/run-local.sh` runs them in order with GitHub-like environment variables, so you can try the Action against a local release folder and a local stand-in for the GitHub API:

```sh
KESTIRO_VERSION=0.1.0 KESTIRO_RELEASE_BASE_URL=https://mirror.example/kestiro/v0.1.0 \
GITHUB_WORKSPACE=/path/to/repo sh integrations/github-action/test/run-local.sh
```

Run it from the top folder of the repository. For a release you signed yourself, also set `KESTIRO_PUBLIC_KEY`.

The Go test `pkg/codehost/action_test.go` of the command-line program does this end to end: it builds `kestiro`, serves it as a signed local release (and a tampered one, which must be refused), scans a demo repository, and checks that a review is saved but not posted at `suggest`, and posted exactly once, capped, at `act and tell me`.
