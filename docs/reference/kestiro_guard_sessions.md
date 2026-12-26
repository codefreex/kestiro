# kestiro guard sessions

List recorded agent sessions

```text
List recorded agent sessions, newest first. Every call in a session is recorded with its decision,
and each record is linked to the one before it, so any later change is detected by "sessions verify".

Usage:
  kestiro guard sessions [flags]
  kestiro guard sessions [command]

Available Commands:
  show        Show every recorded call in a session
  verify      Check that a session record was not changed

Flags:
      --agent string   only this agent
      --limit int      most sessions to list (default 50)
      --since string   only sessions started within this long, e.g. 24h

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

Use "kestiro guard sessions [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard sessions show](kestiro_guard_sessions_show.md): Show every recorded call in a session
- [kestiro guard sessions verify](kestiro_guard_sessions_verify.md): Check that a session record was not changed
