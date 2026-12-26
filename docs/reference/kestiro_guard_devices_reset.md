# kestiro guard devices reset

Start over when you lost every device

```text
Removes every device you confirm with, for when you lost them or forgot the passphrase. The next device you
add works after 24 hours, so someone who resets them without you cannot approve anything at once.

Usage:
  kestiro guard devices reset [flags]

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

Part of [kestiro guard devices](kestiro_guard_devices.md).
