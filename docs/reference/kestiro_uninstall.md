# kestiro uninstall

Remove Kestiro from this computer

```text
Remove what Kestiro added to this computer:

  - the Guard hooks in your coding agents (their settings files go back to how
    they were)
  - the program, its short name kst and, on Windows, its entry in your PATH

Your findings, evidence and recovery points in the Kestiro folder stay, so you
can install again without losing them. To delete them too, together with the
model keys and sign-ins Kestiro stored in the system keychain, add
--delete-data. Deleted recovery points cannot be brought back.

Files in your projects (.kestiro folders, CI workflows, pull requests) are
never touched. If Homebrew, Scoop, winget, npm or a Linux package installed
Kestiro, the program itself is left to that tool, and the command to run is
printed.

Usage:
  kestiro uninstall [flags]

Examples:
  kestiro uninstall --dry-run
  kestiro uninstall
  kestiro uninstall --delete-data --yes

Flags:
      --delete-data    also delete findings, evidence, recovery points, settings and stored keys
      --dry-run        only show what would be removed
      --keep-program   remove the hooks (and data, with --delete-data) but keep the program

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

Part of [kestiro](kestiro.md).
