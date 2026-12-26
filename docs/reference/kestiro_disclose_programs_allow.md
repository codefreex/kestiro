# kestiro disclose programs allow

Confirm that a programme allows live tests with Kestiro

```text
Confirms, with your passphrase, that you read the policy and that it allows automated tests inside its scope. The
confirmation holds for the scope and rules as they are now, and for at most 90 days. Kestiro reads the
scope again every day and stops when it changed.

Usage:
  kestiro disclose programs allow <programme> [flags]

Flags:
      --days int              how long the confirmation holds (at most 90) (default 30)
      --quote string          the sentence that allows automated tools (default: the one written down)
      --safe-harbour string   the safe-harbour clause (default: the one written down)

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

Part of [kestiro disclose programs](kestiro_disclose_programs.md).
