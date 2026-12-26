# kestiro completion powershell

Generate the autocompletion script for powershell

```text
Generate the autocompletion script for powershell.

To load completions in your current shell session:

	kestiro completion powershell | Out-String | Invoke-Expression

To load completions for every new session, add the output of the above command
to your powershell profile.

Usage:
  kestiro completion powershell [flags]

Flags:
      --no-descriptions   disable completion descriptions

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

Part of [kestiro completion](kestiro_completion.md).
