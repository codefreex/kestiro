# kestiro early-warning

Notice files being encrypted or deleted in bulk, and keep the good copies

```text
Looks at folders and S3-compatible storage for the first signs of an extortion attack: many files that
turn unreadable, get a new ending, or disappear within minutes. When that happens Kestiro keeps the
state from before, opens an incident, and asks whether to take the computer off the network. With
--action hold it also stops every agent at once.

Nothing on the computer is cut off without a person, unless a response plan that was approved
beforehand says so (--plan).

Usage:
  kestiro early-warning [command]

Available Commands:
  add         Watch a folder or a storage
  close       Close a warning that you looked at
  list        List them, with the last result
  remove      Remove it and close its findings
  run         Look now, and keep looking until you stop it
  show        Show the last result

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

Use "kestiro early-warning [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro early-warning add](kestiro_early-warning_add.md): Watch a folder or a storage
- [kestiro early-warning close](kestiro_early-warning_close.md): Close a warning that you looked at
- [kestiro early-warning list](kestiro_early-warning_list.md): List them, with the last result
- [kestiro early-warning remove](kestiro_early-warning_remove.md): Remove it and close its findings
- [kestiro early-warning run](kestiro_early-warning_run.md): Look now, and keep looking until you stop it
- [kestiro early-warning show](kestiro_early-warning_show.md): Show the last result
