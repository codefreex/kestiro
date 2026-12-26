# kestiro recover files

Folders whose changes by agents can be undone

```text
Kestiro copies files before a coding agent's action changes them, so kestiro undo can bring them back.
Projects are recorded by themselves when a hooked agent works in them; other folders can be added here.
Copies are compressed and encrypted, stay on this computer, and are removed after 14 days.

Usage:
  kestiro recover files [command]

Available Commands:
  add         Record a folder
  forget      Stop recording a folder and remove its history
  list        List the recorded folders
  look        Look for changes now
  off         Record only the folders you add
  on          Record every project a hooked agent works in
  sessions    List agent sessions that changed files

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

Use "kestiro recover files [command] --help" for more information about a command.
```

Part of [kestiro recover](kestiro_recover.md).

## Commands

- [kestiro recover files add](kestiro_recover_files_add.md): Record a folder
- [kestiro recover files forget](kestiro_recover_files_forget.md): Stop recording a folder and remove its history
- [kestiro recover files list](kestiro_recover_files_list.md): List the recorded folders
- [kestiro recover files look](kestiro_recover_files_look.md): Look for changes now
- [kestiro recover files off](kestiro_recover_files_off.md): Record only the folders you add
- [kestiro recover files on](kestiro_recover_files_on.md): Record every project a hooked agent works in
- [kestiro recover files sessions](kestiro_recover_files_sessions.md): List agent sessions that changed files
