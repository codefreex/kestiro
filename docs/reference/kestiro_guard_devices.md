# kestiro guard devices

Show and change what you confirm important approvals with

```text
Applying a recovery, moving money, rotating a key, merging a fix, raising what automation may do and lifting
a stop need more than a click: a fingerprint, face or PIN in the console, a passphrase in the terminal, or a
phone you trust (kestiro cloud phones). A program running as you, such as a coding agent, cannot give any of them.

The first device is taken on trust. After that, a new device needs a confirmation from one you already use.

Usage:
  kestiro guard devices [flags]
  kestiro guard devices [command]

Available Commands:
  add         Set a passphrase for this terminal
  remove      Take a device away
  reset       Start over when you lost every device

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

Use "kestiro guard devices [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard devices add](kestiro_guard_devices_add.md): Set a passphrase for this terminal
- [kestiro guard devices remove](kestiro_guard_devices_remove.md): Take a device away
- [kestiro guard devices reset](kestiro_guard_devices_reset.md): Start over when you lost every device
