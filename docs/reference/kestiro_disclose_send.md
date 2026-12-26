# kestiro disclose send

Read one report and send it

```text
Shows the exact report, asks you to type SEND after reading it and then for your passphrase, and sends it to the
programme, the maintainers or the vendor. For a platform without an interface it writes the finished text
to a file and gives you the page where you submit it.

This works for one report at a time, only at an interactive terminal, and --yes does not skip anything.

Usage:
  kestiro disclose send <report> [flags]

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

Part of [kestiro disclose](kestiro_disclose.md).
