# kestiro tripwire

Plant and watch tripwires: decoy keys, rows, routes, tools and documents

```text
Tripwires are decoys nobody has a reason to touch: a fake cloud key, a fake API token, a fake
database row, a decoy web route, a decoy AI tool and a decoy document. When anything uses one,
Kestiro raises a top-priority alert with who touched it and how. Tripwires never grant access to
anything real.

Plant tripwires with kestiro tripwire plant, run kestiro tripwire listen (or kestiro runtime proxy for
decoy routes) to catch touches, and see them with kestiro tripwire history.

Usage:
  kestiro tripwire [command]

Examples:
  kestiro tripwire plant aws-key --file ~/.aws/config
  kestiro tripwire plant api-token --file .env
  kestiro tripwire plant url-route --path /admin/backup.zip
  kestiro tripwire plant mcp-tool --file .mcp.json
  kestiro tripwire plant document --file "Shared/Passwords 2026.docx"
  kestiro tripwire listen
  kestiro tripwire list

Available Commands:
  check       Look for planted decoy values in a file, paste or log
  history     Show recorded tripwire touches
  list        List planted tripwires
  listen      Run the listener that tripwires call when touched
  plant       Plant a tripwire
  remove      Remove a tripwire and take it out of the file it was planted in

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

Use "kestiro tripwire [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro tripwire check](kestiro_tripwire_check.md): Look for planted decoy values in a file, paste or log
- [kestiro tripwire history](kestiro_tripwire_history.md): Show recorded tripwire touches
- [kestiro tripwire list](kestiro_tripwire_list.md): List planted tripwires
- [kestiro tripwire listen](kestiro_tripwire_listen.md): Run the listener that tripwires call when touched
- [kestiro tripwire plant](kestiro_tripwire_plant.md): Plant a tripwire
- [kestiro tripwire remove](kestiro_tripwire_remove.md): Remove a tripwire and take it out of the file it was planted in
