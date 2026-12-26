# kestiro rollout render

Deploy a commit or image on Render and watch it

```text
Deploy a commit or an image on Render. Render builds it and sends traffic to it
only after its own health check. Then Kestiro watches the live site and goes
back to the deploy from before when something is wrong.

The key comes from RENDER_API_KEY.

Usage:
  kestiro rollout render <service> [flags]

Examples:
  kestiro rollout render srv-cq1abc2def3 --commit 3f2a9c1 --site https://shop.onrender.com --path /health

Flags:
      --commit string           commit to deploy
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --image string            image to deploy, for services that run an image
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 20m0s)
      --site string             address of the live site, for example https://example.com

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
