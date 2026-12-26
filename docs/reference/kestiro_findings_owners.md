# kestiro findings owners

Show who looks after each finding, from CODEOWNERS or Git history

```text
Reads the project's CODEOWNERS file (GitHub, GitLab or Bitbucket) and, when that file does not name anyone, the Git history of the finding's lines.

A person who already assigned a finding is never overwritten. Pass --apply to write the worked-out owners onto findings that nobody has taken.

Usage:
  kestiro findings owners [flags]

Examples:
  kestiro findings owners
  kestiro findings owners --apply
  kestiro findings owners --json

Flags:
      --apply   write worked-out owners onto findings a person has not assigned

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

Part of [kestiro findings](kestiro_findings.md).
