# kestiro update

Update Kestiro after checking its signature

```text
Download the newest Kestiro release and replace this binary with it.

Before anything changes, Kestiro checks that the release's checksum list is
signed with the Kestiro release key built into this binary, and that the
downloaded archive matches its checksum. The new binary is started once
("kestiro version") before it replaces the old one. If any check fails,
nothing is changed.

Set KESTIRO_NO_UPDATE=1 or use --no-update or --offline to turn update checks
off; Kestiro then makes no network request. Kestiro never looks for updates on
its own: only this command does.

If you installed Kestiro with Homebrew, Scoop, winget, npm or a Linux package,
update it with that tool instead.

Usage:
  kestiro update [flags]

Examples:
  kestiro update --check
  kestiro update
  kestiro update --version 0.4.1

Flags:
      --allow-downgrade   allow installing an older release than the one you have
      --check             only say whether a newer release exists
      --from string       download from this release folder (a mirror); the signature is still checked
      --version string    install this release instead of the newest, e.g. 0.4.1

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
