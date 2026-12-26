# kestiro rollout heroku

Release a slug or image on Heroku and watch it

```text
Release a finished slug or image on Heroku, for example the one that your
staging app runs. All traffic moves at once. Then Kestiro watches the app and
goes back to the release from before when a process crashes or the site fails.

The key comes from HEROKU_API_KEY.

Usage:
  kestiro rollout heroku <app> [flags]

Examples:
  kestiro rollout heroku shop --slug 01234567-89ab-cdef-0123-456789abcdef --path /health

Flags:
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --image string            id of the image, for apps that run images
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 10m0s)
      --site string             address of the live site, for example https://example.com
      --slug string             id of the slug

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
