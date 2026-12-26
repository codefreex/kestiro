# kestiro rollout vercel

Put a Vercel deployment live

```text
Put a finished Vercel deployment live. Kestiro first tries it on its own
address. When the project has rolling releases on, it goes through the stages
that are set there; add --site so that both versions can be compared at each
stage. Otherwise all traffic moves at once. Going back uses Vercel's instant
rollback, after which new deployments no longer go live by themselves until you
turn that on again in Vercel.

The token comes from VERCEL_TOKEN. For protected deployments, also set
VERCEL_AUTOMATION_BYPASS_SECRET.

Usage:
  kestiro rollout vercel <project> [flags]

Examples:
  kestiro rollout vercel shop --deployment shop-git-main-acme.vercel.app --site https://shop.example.com --path /

Flags:
      --deployment string       id or address of the deployment
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 5m0s)
      --site string             address of the live site, for example https://example.com
      --team string             id of the team, when the project belongs to one (default: VERCEL_ORG_ID)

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
