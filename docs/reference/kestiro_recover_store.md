# kestiro recover store

Change history and recovery for a store, website, Stripe account or object storage

```text
Records the change history of a store, and recovers what an agent changed while keeping what
people changed. Besides WooCommerce and Shopify stores it works for WordPress sites (posts, pages,
plugins and settings), Stripe accounts (customers, products and prices) and S3-compatible storage.

Changes an agent makes through kestiro recover store proxy, or kestiro guard run --store, are recorded
with its session. Everyone else's changes come from the store's signed webhooks (kestiro recover store
listen) and from snapshots that catch anything a webhook missed (kestiro recover store snapshot).

A store has no transactions, so a recovery runs step by step. If the store stops answering, run
kestiro recover store resume: confirmed steps are not repeated. If the checks after a recovery fail,
every step is reversed. Kestiro never creates, changes or removes refunds: those become tasks for you.

Usage:
  kestiro recover store [command]

Available Commands:
  add         Start recording the change history of a store, website, account or storage
  apply       Apply a store recovery after a person approves it
  list        List captured stores
  listen      Receive the store's webhooks and take snapshots on a schedule
  preview     Show what a store recovery would restore, keep and change (writes nothing)
  proxy       Check and record what an agent does through the store's API
  resume      Continue a store recovery that stopped because the store did not answer
  sessions    List agent sessions that changed the store
  snapshot    Read the whole store and record what changed since the last look
  undo        Undo a store recovery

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

Use "kestiro recover store [command] --help" for more information about a command.
```

Part of [kestiro recover](kestiro_recover.md).

## Commands

- [kestiro recover store add](kestiro_recover_store_add.md): Start recording the change history of a store, website, account or storage
- [kestiro recover store apply](kestiro_recover_store_apply.md): Apply a store recovery after a person approves it
- [kestiro recover store list](kestiro_recover_store_list.md): List captured stores
- [kestiro recover store listen](kestiro_recover_store_listen.md): Receive the store's webhooks and take snapshots on a schedule
- [kestiro recover store preview](kestiro_recover_store_preview.md): Show what a store recovery would restore, keep and change (writes nothing)
- [kestiro recover store proxy](kestiro_recover_store_proxy.md): Check and record what an agent does through the store's API
- [kestiro recover store resume](kestiro_recover_store_resume.md): Continue a store recovery that stopped because the store did not answer
- [kestiro recover store sessions](kestiro_recover_store_sessions.md): List agent sessions that changed the store
- [kestiro recover store snapshot](kestiro_recover_store_snapshot.md): Read the whole store and record what changed since the last look
- [kestiro recover store undo](kestiro_recover_store_undo.md): Undo a store recovery
