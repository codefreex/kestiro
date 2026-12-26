# kestiro recover store proxy

Check and record what an agent does through the store's API

```text
Serves the store's own API on an address of this machine. Point the agent's store settings at it: the
WooCommerce REST API (/wp-json/wc/v3/) or Shopify's Admin API (/admin/api/, REST and GraphQL).

Every request is checked by Guard like any other action of the agent. Policies can name them
<store>.orders.update, <store>.products.delete, <store>.refunds.create and so on, and limit the amount of
a refund. What a request changed is recorded for the agent's session, so kestiro recover store preview and
apply can take back exactly those changes and keep everyone else's.

Changes of the store itself, for example its payment methods, taxes, shipping or discounts, cannot be undone.
They wait for a person's approval once a signed policy is in force; before that they are only noted.

By default the agent keeps using its own store API key. With --hold-key it never sees one: it signs in with
an access token (kestiro guard tokens create) in the place of the key, and Kestiro adds the saved key.

Requests whose changes cannot be recorded, for example Shopify bulk operations, are refused unless you
give --allow-unrecorded. So are changes to the store's webhooks and access tokens, which let others read
the store past Kestiro.

Usage:
  kestiro recover store proxy <name> --agent <name> [flags]

Examples:
  kestiro recover store proxy shop --agent price-bot
  kestiro recover store proxy shop --hold-key --listen 0.0.0.0:7443 --tls-cert shop.pem --tls-key shop.key

Flags:
      --agent string             the agent that uses this address
      --allow-unrecorded         pass on requests whose changes Kestiro cannot record
      --approval-wait duration   how long a held request waits for approval before the agent is told to retry (default 30s)
      --env string               where the agent runs: lab, staging or production
      --hold-key                 keep the store's key from the agent; it signs in with an access token
      --listen string            address the agent connects to (default "127.0.0.1:7412")
      --team string              the agent's team
      --tls-cert string          certificate for this address (needed for addresses other than this machine)
      --tls-key string           key for --tls-cert
      --tokens                   let requests name their agent with an access token in the Kestiro-Agent-Token header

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

Part of [kestiro recover store](kestiro_recover_store.md).
