# kestiro completion

Generate the autocompletion script for the specified shell

```text
Generate the autocompletion script for kestiro for the specified shell.
See each sub-command's help for details on how to use the generated script.

Usage:
  kestiro completion [command]

Available Commands:
  bash        Generate the autocompletion script for bash
  fish        Generate the autocompletion script for fish
  powershell  Generate the autocompletion script for powershell
  zsh         Generate the autocompletion script for zsh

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

Use "kestiro completion [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro completion bash](kestiro_completion_bash.md): Generate the autocompletion script for bash
- [kestiro completion fish](kestiro_completion_fish.md): Generate the autocompletion script for fish
- [kestiro completion powershell](kestiro_completion_powershell.md): Generate the autocompletion script for powershell
- [kestiro completion zsh](kestiro_completion_zsh.md): Generate the autocompletion script for zsh
