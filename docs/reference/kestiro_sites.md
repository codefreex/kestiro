# kestiro sites

Check WordPress, WooCommerce, Shopify and Stripe accounts

```text
Shows what is in your websites, shops and payment accounts (plugins, people, rights, messages to other
systems) and what is set up in a way that attackers use. Connect one first, with kestiro connect
wordpress, woocommerce, shopify or stripe. Reading changes nothing.

kestiro sites record keeps every change from then on, so that what an agent breaks can be undone.

Usage:
  kestiro sites [command]

Available Commands:
  check       Read the sites now and report what is wrong
  list        Show each site with its inventory
  record      Record changes from now on, so they can be undone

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

Use "kestiro sites [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro sites check](kestiro_sites_check.md): Read the sites now and report what is wrong
- [kestiro sites list](kestiro_sites_list.md): Show each site with its inventory
- [kestiro sites record](kestiro_sites_record.md): Record changes from now on, so they can be undone
