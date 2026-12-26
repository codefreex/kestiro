# kestiro accounts check

Check connected accounts now

```text
Reads the accounts and reports what is wrong. The results go into your findings, with an owner and
the steps to repair them. A finding closes by itself when the mistake is gone. Without a name every
account is checked. Stop agents ends a running check.

Usage:
  kestiro accounts check [account]... [flags]

Examples:
  kestiro accounts check
  kestiro accounts check 123456789012 --fail-on high
  kestiro accounts check --due

Flags:
      --due              check only the accounts whose time has come
      --fail-on string   end with exit code 1 when a finding has this severity or a higher one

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

Part of [kestiro accounts](kestiro_accounts.md).
