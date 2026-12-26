# kestiro fuzz kernel import

Save KASAN or syzbot crash reports as unconfirmed findings

```text
Save KASAN or syzbot crash reports as unconfirmed findings

Usage:
  kestiro fuzz kernel import <report>... [flags]

Examples:
  kestiro fuzz kernel import reports/kasan-*.txt
  kestiro fuzz kernel import syz-workdir/crashes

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

Part of [kestiro fuzz kernel](kestiro_fuzz_kernel.md).
