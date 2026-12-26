# kestiro rollout cloudflare

Put a new version of a Cloudflare Worker live in steps

```text
Move traffic to an uploaded version of a Cloudflare Worker in steps. Upload it
first with "wrangler versions upload", which shows its id. With --site Kestiro
sends requests to each version and compares them.

The token comes from CLOUDFLARE_API_TOKEN and needs the permission to edit
Workers scripts.

Usage:
  kestiro rollout cloudflare <worker> [flags]

Examples:
  kestiro rollout cloudflare shop --version 095f00a7-23a7-43b7-a227-e4c97cab5f22 --site https://shop.example.com

Flags:
      --account string          id of the account (default: CLOUDFLARE_ACCOUNT_ID)
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 2m0s)
      --site string             address of the live site, for example https://example.com
      --steps ints              shares of the traffic for the new version, in percent (default [10,50,100])
      --version string          id of the new version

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

Part of [kestiro rollout](kestiro_rollout.md).
