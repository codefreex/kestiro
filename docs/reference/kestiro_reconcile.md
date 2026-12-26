# kestiro reconcile

Compare payments, shop orders and your database, and explain what differs

```text
Compares the payments in Stripe, the orders in WooCommerce or Shopify, and the orders table of your
database: customers charged twice, payments without an order, paid orders without a payment, amounts
and refunds that differ. Each difference comes with ways to put it right.

Kestiro writes only to the shop and the database, and only after a person approved the plan
(kestiro repairs). Refunds and charges are never made by Kestiro: it gives you the link.

Usage:
  kestiro reconcile [command]

Available Commands:
  add         Say what to compare, and compare it
  check       Check now
  list        List them, with the last result
  remove      Remove it and close its findings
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

Use "kestiro reconcile [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro reconcile add](kestiro_reconcile_add.md): Say what to compare, and compare it
- [kestiro reconcile check](kestiro_reconcile_check.md): Check now
- [kestiro reconcile list](kestiro_reconcile_list.md): List them, with the last result
- [kestiro reconcile remove](kestiro_reconcile_remove.md): Remove it and close its findings
- [kestiro reconcile show](kestiro_reconcile_show.md): Show the last result
