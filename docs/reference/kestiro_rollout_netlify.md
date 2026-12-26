# kestiro rollout netlify

Publish a Netlify deploy

```text
Publish a finished Netlify deploy, for example a preview or a draft. Kestiro
first tries it on its own address and compares it with the published one. Then
all traffic moves at once, and Kestiro keeps watching. Going back publishes the
deploy from before.

The token comes from NETLIFY_AUTH_TOKEN.

Usage:
  kestiro rollout netlify <site> [flags]

Examples:
  kestiro rollout netlify shop.netlify.app --deploy 65f0c2d9a1b2c3d4e5f60718

Flags:
      --deploy string           id of the deploy
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 5m0s)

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
