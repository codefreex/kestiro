# kestiro recover store listen

Receive the store's webhooks and take snapshots on a schedule

```text
Runs until stopped (Ctrl+C). Point the store's webhooks for orders, products, customers and refunds
at http://<this machine>:<port>/webhook. Every webhook must be signed with the store's webhook secret;
unsigned ones are refused. A snapshot runs on start and then on the --every schedule.

Usage:
  kestiro recover store listen <name> [flags]

Flags:
      --addr string    address to receive webhooks on (default "127.0.0.1:8787")
      --every string   how often to take a snapshot (0 to turn off) (default "15m")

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
