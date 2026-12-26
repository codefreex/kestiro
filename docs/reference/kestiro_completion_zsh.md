# kestiro completion zsh

Generate the autocompletion script for zsh

```text
Generate the autocompletion script for the zsh shell.

If shell completion is not already enabled in your environment you will need
to enable it.  You can execute the following once:

	echo "autoload -U compinit; compinit" >> ~/.zshrc

To load completions in your current shell session:

	source <(kestiro completion zsh)

To load completions for every new session, execute once:

#### Linux:

	kestiro completion zsh > "${fpath[1]}/_kestiro"

#### macOS:

	kestiro completion zsh > $(brew --prefix)/share/zsh/site-functions/_kestiro

You will need to start a new shell for this setup to take effect.

Usage:
  kestiro completion zsh [flags]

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
