# kestiro fix

Generate, test and open a fix for a finding

```text
Writes a fix for each finding on a new branch (kestiro/fix-KST-12) and opens a draft pull request.

For each finding Kestiro finds the root cause, writes a test that fails while the flaw exists, generates
several candidate fixes, runs your build and tests for each one in an isolated container, has a model from a
different family review the passing ones, and keeps the best. Nothing is merged, and Kestiro never writes
to your default branch or a protected branch (it stops with exit code 3).

Kestiro works with GitHub, GitLab, Bitbucket Cloud and Azure DevOps. The pull request (on GitLab: merge request)
needs a token with write access to your repository: connect the account in the console under Extensions, or set
GH_TOKEN, GITLAB_TOKEN, BITBUCKET_TOKEN or AZURE_DEVOPS_EXT_PAT. For your own server, connect it with its address
or set KESTIRO_GITHUB_API_URL, KESTIRO_GITLAB_URL or KESTIRO_AZURE_DEVOPS_URL. A token is only ever sent to the
public service or to a server you named. With --no-pr the fix stays on a local branch.

Examples:
  kestiro fix KST-12
  kestiro fix KST-12 --candidates 5 --verifier-model openai:gpt-6-luna
  kestiro fix --all --severity high --no-pr
  kestiro fix KST-4 --test-cmd "npm test" --plan

A fix that was stopped continues where it was when you run the same command again. What the model
already wrote is used again, so you do not pay for it twice.

Every fix is kept with its steps and tests: see kestiro fix list and kestiro fix show KST-12. After you
deployed, kestiro fix deployed runs the proof again on the deployed system.

Usage:
  kestiro fix <finding>... [flags]
  kestiro fix [command]

Available Commands:
  connect-github Save a GitHub token for opening pull requests
  deployed       After a deploy: run the proofs again on the deployed system
  list           Show the fixes of this project and their pull requests
  open           Open the pull request of a fix that is on a local branch
  rules          Show or change what Kestiro may do with fixes by itself
  show           Show a fix: its steps, tests, pull request and what happened after the deploy
  sync           Follow open pull requests: read their state, and merge what your rules allow
  undo           Take a fix back: close its pull request, or open one that reverts it
  upgrades       Propose safe versions of vulnerable packages, as far as your automation level allows

Flags:
      --all                     fix every open, confirmed or likely finding (use --severity to narrow)
      --branch string           branch name for the fix (default kestiro/fix-KST-<n>)
      --build-cmd string        build command (default: from your project settings)
      --candidates int          candidate fixes to generate (1 to 8) (default 3)
      --draft                   open pull requests as drafts (default true)
      --image string            container image for builds and tests (default: chosen from the project's language)
      --isolation string        isolation to use: auto, microvm, gvisor or docker (default "auto")
      --no-pr                   keep the fix on a local branch; do not open a pull request
      --plan                    show the cost range, then stop without spending
      --remote string           Git remote that points at your code host (default "origin")
      --repo-config             allow reading .kestiro/project.yaml from the repository
      --severity string         with --all: lowest severity to fix (critical, high, medium, low)
      --test-cmd string         test command (default: from your project settings, or detected)
      --verifier-model string   model that reviews each fix, as provider:model (must be a different model family)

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

Use "kestiro fix [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro fix connect-github](kestiro_fix_connect-github.md): Save a GitHub token for opening pull requests
- [kestiro fix deployed](kestiro_fix_deployed.md): After a deploy: run the proofs again on the deployed system
- [kestiro fix list](kestiro_fix_list.md): Show the fixes of this project and their pull requests
- [kestiro fix open](kestiro_fix_open.md): Open the pull request of a fix that is on a local branch
- [kestiro fix rules](kestiro_fix_rules.md): Show or change what Kestiro may do with fixes by itself
- [kestiro fix show](kestiro_fix_show.md): Show a fix: its steps, tests, pull request and what happened after the deploy
- [kestiro fix sync](kestiro_fix_sync.md): Follow open pull requests: read their state, and merge what your rules allow
- [kestiro fix undo](kestiro_fix_undo.md): Take a fix back: close its pull request, or open one that reverts it
- [kestiro fix upgrades](kestiro_fix_upgrades.md): Propose safe versions of vulnerable packages, as far as your automation level allows
