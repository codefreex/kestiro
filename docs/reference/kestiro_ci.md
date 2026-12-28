# kestiro ci

Add Kestiro to your CI pipeline

```text
Add a Kestiro scan to GitHub Actions, GitLab CI or Bitbucket Pipelines.

The job installs Kestiro with the install script (which checks the release
signature and checksum), scans every pull or merge request and every push to
your default branch, and fails when a finding at or above the severity you
choose is Likely, Confirmed or reached by untrusted input. The log says how
many others there are.

Usage:
  kestiro ci [flags]
  kestiro ci [command]

Available Commands:
  init        Write a CI workflow that scans every change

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

Use "kestiro ci [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro ci init](kestiro_ci_init.md): Write a CI workflow that scans every change
