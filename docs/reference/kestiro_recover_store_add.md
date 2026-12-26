# kestiro recover store add

Start recording the change history of a store, website, account or storage

```text
Saves the store's address and API credentials (sealed with this machine's key) and takes the first
snapshot. Credentials are read from environment variables so they never appear on the command line:

  WooCommerce: KESTIRO_STORE_KEY and KESTIRO_STORE_SECRET (a REST API key with read access, or
               read/write to apply recoveries)
  Shopify:     KESTIRO_STORE_TOKEN (an Admin API access token from a custom app with the access scopes
               read_orders, read_all_orders, read_products and read_customers, and to apply
               recoveries write_orders, write_products, write_customers and write_inventory)
  WordPress:   KESTIRO_STORE_KEY (a user name) and KESTIRO_STORE_SECRET (an application password of that
               user, from Users, Profile in WordPress; an administrator, to include plugins and settings)
  Stripe:      KESTIRO_STORE_KEY (a restricted key: read access to charges, refunds, customers,
               products and prices, and write access to the last three to apply recoveries)
  Storage:     KESTIRO_STORE_KEY and KESTIRO_STORE_SECRET (an access key of S3-compatible storage), with
               --bucket. Give --url for storage outside AWS.
  All stores:  KESTIRO_STORE_WEBHOOK_SECRET (the secret webhooks are signed with), optional

Usage:
  kestiro recover store add <name> --platform woocommerce|shopify|wordpress|stripe|storage --url <address> [flags]

Flags:
      --api-version string   Shopify Admin API version (default 2025-01)
      --bucket string        storage: the bucket to record
      --currency string      the store's currency, used for refunds (default: read from the store)
      --env string           environment: production, staging or lab (default "production")
      --host-style           storage: put the bucket name in the host name
      --keep string          how long to keep change history (the undo window) (default "30d")
      --no-snapshot          save the store without taking the first snapshot
      --platform string      woocommerce, shopify, wordpress, stripe or storage
      --prefix string        storage: record only objects whose name starts with this
      --region string        storage: the region of the bucket (default us-east-1)
      --url string           the address, for example https://shop.example.com or my-shop.myshopify.com (not needed for Stripe and AWS)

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
