# kestiro recover

Recovery: undo what an agent changed, keep what people changed

```text
Recovery keeps a change history of your database: every row an agent inserts, updates or deletes,
with the row before and after and the agent session that made the change.

When an agent does damage, preview a recovery for its session. The preview shows which rows go back,
which later changes by people are kept, any conflicts, and the customers and money affected. Nothing
is written until a person approves that exact plan. A recovery runs in one transaction, is checked
afterwards, and can itself be undone during the undo window (30 days by default).

Recovery never moves money: refunds and charges become tasks for you.

For files, see kestiro undo and kestiro recover files. For WooCommerce and Shopify stores, WordPress
sites, Stripe accounts and object storage, see kestiro recover store.

Usage:
  kestiro recover [command]

Available Commands:
  apply       Apply a recovery in one transaction, after a person approves it
  capture     Start recording a database's change history
  cleanup     Remove change history past the undo window now, or show when that last happened
  files       Folders whose changes by agents can be undone
  held        Schema changes and truncates: list them and allow a held one once
  preview     Show what a recovery would restore, keep and change (writes nothing)
  sessions    List agent sessions that changed data
  store       Change history and recovery for a store, website, Stripe account or object storage
  tasks       Refunds, charges and reviews a recovery left for you
  undo        Undo a recovery, returning every row it changed to exactly how it was
  verify      Check that change recording works, or that a recovery still holds
  watch       Keep change history up to date and remove old history on schedule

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

Use "kestiro recover [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro recover apply](kestiro_recover_apply.md): Apply a recovery in one transaction, after a person approves it
- [kestiro recover capture](kestiro_recover_capture.md): Start recording a database's change history
- [kestiro recover cleanup](kestiro_recover_cleanup.md): Remove change history past the undo window now, or show when that last happened
- [kestiro recover files](kestiro_recover_files.md): Folders whose changes by agents can be undone
- [kestiro recover held](kestiro_recover_held.md): Schema changes and truncates: list them and allow a held one once
- [kestiro recover preview](kestiro_recover_preview.md): Show what a recovery would restore, keep and change (writes nothing)
- [kestiro recover sessions](kestiro_recover_sessions.md): List agent sessions that changed data
- [kestiro recover store](kestiro_recover_store.md): Change history and recovery for a store, website, Stripe account or object storage
- [kestiro recover tasks](kestiro_recover_tasks.md): Refunds, charges and reviews a recovery left for you
- [kestiro recover undo](kestiro_recover_undo.md): Undo a recovery, returning every row it changed to exactly how it was
- [kestiro recover verify](kestiro_recover_verify.md): Check that change recording works, or that a recovery still holds
- [kestiro recover watch](kestiro_recover_watch.md): Keep change history up to date and remove old history on schedule
