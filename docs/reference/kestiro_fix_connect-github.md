# kestiro fix connect-github

Save a GitHub token for opening pull requests

```text
Reads a GitHub token from standard input, checks it with GitHub and saves it in your system keychain
(or Kestiro's encrypted key file). The token needs permission to write contents and pull requests on the
repositories you fix. GH_TOKEN and GITHUB_TOKEN, when set, are used instead of the saved token.

Example:
  gh auth token | kestiro fix connect-github

Usage:
  kestiro fix connect-github [flags]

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

Part of [kestiro fix](kestiro_fix.md).
