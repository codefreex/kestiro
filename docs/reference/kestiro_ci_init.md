# kestiro ci init

Write a CI workflow that scans every change

```text
Write a CI workflow that runs "kestiro scan" on every pull or merge
request and on pushes to the default branch.

Files written:
  GitHub     .github/workflows/kestiro.yml (results go to code scanning)
  GitLab     .gitlab/kestiro.gitlab-ci.yml, included from .gitlab-ci.yml
  Bitbucket  bitbucket-pipelines.yml

Kestiro picks the provider from your git remote when --provider is not given.
Existing files are never changed unless you pass --force; when your own
.gitlab-ci.yml or bitbucket-pipelines.yml already exists, Kestiro tells you
the lines to add instead.

Usage:
  kestiro ci init [flags]

Examples:
  kestiro ci init
  kestiro ci init --provider github --fail-on critical
  kestiro ci init --profile release
  kestiro ci init --provider gitlab,bitbucket --print

Flags:
      --branch string            default branch to scan on push (default: from git)
      --fail-on string           fail the job on findings at or above this severity that are Likely, Confirmed or reached by untrusted input (default "high")
      --fail-on-unconfirmed      fail the job on Unconfirmed findings at that severity too
      --force                    replace files Kestiro wrote before, or your own CI file
      --kestiro-version string   Kestiro release the job installs (default: this version, or latest for development builds)
      --print                    print the files instead of writing them
      --profile string           scan profile the job uses (see kestiro profile list)
      --provider strings         github, gitlab or bitbucket (default: from the git remote)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro ci](kestiro_ci.md).
