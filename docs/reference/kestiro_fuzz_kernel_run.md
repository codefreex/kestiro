# kestiro fuzz kernel run

Run syz-manager in a lab for a set time and save the crashes it finds

```text
Run syz-manager in a lab for a set time and save the crashes it finds

Usage:
  kestiro fuzz kernel run [flags]

Examples:
  kestiro fuzz kernel run --config lab/syz.cfg --environment lab --time 2h

Flags:
      --config string        syzkaller manager configuration file
      --environment string   must be lab
      --time duration        how long to fuzz (at most 24h) (default 1h0m0s)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro fuzz kernel](kestiro_fuzz_kernel.md).
