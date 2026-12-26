# kestiro completion bash

Generate the autocompletion script for bash

```text
Generate the autocompletion script for the bash shell.

This script depends on the 'bash-completion' package.
If it is not installed already, you can install it via your OS's package manager.

To load completions in your current shell session:

	source <(kestiro completion bash)

To load completions for every new session, execute once:

#### Linux:

	kestiro completion bash > /etc/bash_completion.d/kestiro

#### macOS:

	kestiro completion bash > $(brew --prefix)/etc/bash_completion.d/kestiro

You will need to start a new shell for this setup to take effect.

Usage:
  kestiro completion bash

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
