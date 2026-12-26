# kestiro rollout lambda

Put a new version of an AWS Lambda function live in steps

```text
Move the traffic of an alias to another published version of a Lambda function
in steps. Kestiro watches the errors that AWS counts for the new version. They
arrive about a minute late, so keep --hold at 2 minutes or more. With --site it
also sends requests to the address of the alias.

The keys come from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
AWS_SESSION_TOKEN.

Usage:
  kestiro rollout lambda <function> [flags]

Examples:
  kestiro rollout lambda shop --alias live --version 12 --region eu-central-1 --hold 3m

Flags:
      --alias string            alias that your callers use
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 2m0s)
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 2m0s)
      --region string           AWS region (default: AWS_REGION)
      --site string             address of the live site, for example https://example.com
      --steps ints              shares of the traffic for the new version, in percent (default [10,50,100])
      --version string          number of the new version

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
