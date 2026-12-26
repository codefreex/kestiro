# kestiro fix list

Show the fixes of this project and their pull requests

```text
Show the fixes of this project and their pull requests

Usage:
  kestiro fix list [flags]

Examples:
  kestiro fix list
  kestiro fix list --status pr_opened

Flags:
      --all-projects     fixes of every project on this computer
      --limit int        the most fixes to show (default 50)
      --status strings   only fixes in these states (generating, testing, ready, waiting_for_approval, pr_opened, merged, closed, undone, failed, cancelled)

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
