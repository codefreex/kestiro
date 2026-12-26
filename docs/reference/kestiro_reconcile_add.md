# kestiro reconcile add

Say what to compare, and compare it

```text
Say what to compare, and compare it

Usage:
  kestiro reconcile add <name> [flags]

Examples:
  kestiro reconcile add shop --stripe stripe-live --store shop --database shop-db --table orders

Flags:
      --amount-column string    its column with the amount (default: found by name)
      --database string         the recorded database (kestiro recover capture)
      --days int                how many days back to compare (default 30)
      --every string            how often to compare, or never (default "1d")
      --number-column string    its column with the order number of the shop (default: found by name)
      --payment-column string   its column with the Stripe payment id (default: found by name)
      --status-column string    its column with the status (default: found by name)
      --store string            the recorded shop
      --stripe string           the recorded Stripe account (kestiro recover store add --kind stripe)
      --table string            the table with the orders
      --wait int                how many minutes a difference may last before it counts (default 30)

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

Part of [kestiro reconcile](kestiro_reconcile.md).
